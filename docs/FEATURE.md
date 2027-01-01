# Features

## Scope and Shared Rules

This specification distinguishes **Supported** behavior at the reviewed RSAuth revision from **Required** approved work that remains incomplete. Open questions identify decisions and verification gaps. Reference names for configuration and public APIs let an integrator recognize the existing product. An equivalent product may use different internal modules and HTTP paths while preserving the behavior, permission boundaries, interoperability and meanings below.

| Actor | Authority |
| --- | --- |
| Anonymous visitor | Can use enabled sign-in, enrollment and recovery entry points and read prerequisites. Cannot get authenticated account data or mutate an account merely by knowing its name. |
| Signed-in user | Manages their own profile, sessions, factors and vault within policy. A pending account has only the specifically permitted setup, account status, logout and approval flows. |
| Platform manager | Role between user and administrator. The host application defines its business powers. It is not a collection management grant. |
| Platform administrator | Manages identity and account state within the administrator and MFA policies. It does not inherently have a vault key or access to a shared collection. |
| Group manager and accepted group member | The checked group and ancestors determine management, inheritance and key access. The application decides who may edit its records and what the records mean. |
| Service client, device client, and background job | A scoped token grants the named operations. A browser-approved device holds a tracked session subject to session policy. An authorized background job can open only a currently server-readable vault and acts through a purpose-bound capability. |
| Application operator | Chooses features, storage, providers, mail, deployment keys, backups, deadlines and maintenance. Each installation controls its own accounts and data. |

Account identities, authentication, application permissions, and cryptographic access are separate. Signing in or resetting an account does not automatically decrypt its data. Membership in a group can allow obtaining its key while the application continues to refuse an edit. Disabling an account or revoking a token ends live access. It cannot erase data or keys already obtained by a recipient. Every app must define its own resource access and retention rules.

RSAuth is a Rust library in the application's server, with PostgreSQL storage by default, an optional axum adapter, TypeScript contracts, and Rust and browser WebAssembly vault clients. The product supplies no end-user UI or hosted service. The app builds the sign-in, approval, recovery, management and vault interfaces. Browser/native capabilities depend on enabled features and hardware. The standalone example is an integration fixture, distinct from an application supplied to end users.

## Feature Index

| ID | Outcome | Status | Applies to |
| --- | --- | --- | --- |
| [F-S01](#f-s01-compose-and-start-an-isolated-installation) | Compose and Start an Isolated Installation | Supported | Application operators and integrations |
| [F-S02](#f-s02-install-and-check-the-authentication-schema) | Install and Check the Authentication Schema | Supported | Application operators and integrations |
| [F-S03](#f-s03-mount-optional-http-routes-and-protect-app-requests) | Mount Optional HTTP Routes and Protect App Requests | Supported | Application operators and integrations |
| [F-S04](#f-s04-bound-request-bodies-and-handle-transport-failures) | Bound Request Bodies and Handle Transport Failures | Supported | Application operators and integrations |
| [F-S05](#f-s05-use-the-rust-typescript-and-webassembly-integration-surfaces) | Use the Rust, TypeScript and WebAssembly Integration Surfaces | Supported | Application operators and integrations |
| [F-S06](#f-s06-deliver-mail-through-an-injected-or-built-in-transport) | Deliver Mail Through an Injected or Built-In Transport | Supported | Application operators and integrations |
| [F-S07](#f-s07-run-maintenance-and-drain-pending-work) | Run Maintenance and Drain Pending Work | Supported | Application operators and integrations |
| [F-S08](#f-s08-protect-rotate-and-recover-server-held-encryption-material) | Protect, Rotate and Recover Server-Held Encryption Material | Supported | Application operators and integrations |
| [F-S09](#f-s09-back-up-and-restore-without-reviving-revoked-access) | Back Up and Restore Without Reviving Revoked Access | Supported | Application operators and integrations |
| [F-S10](#f-s10-disclose-data-visibility-and-record-safe-diagnostics) | Disclose Data Visibility and Record Safe Diagnostics | Supported | Application operators and integrations |
| [F-S11](#f-s11-run-the-example-integration-and-developer-commands) | Run the Example Integration and Developer Commands | Supported | Application operators and integrations |
| [F-S12](#f-s12-configure-feature-policies-and-integration-defaults) | Configure Feature Policies and Integration Defaults | Supported | Application operators and integrations |
| [F-A01](#f-a01-the-application-discovers-enabled-sign-in-and-recovery-options) | The application discovers enabled sign-in and recovery options | Supported | Accounts and sign-in clients |
| [F-A02](#f-a02-an-operator-claims-the-first-administrator) | An operator claims the first administrator | Supported | Accounts and sign-in clients |
| [F-A03](#f-a03-pending-accounts-get-controlled-access-and-an-approval-decision) | Pending accounts get controlled access and an approval decision | Supported | Accounts and sign-in clients |
| [F-A04](#f-a04-an-administrator-manages-accounts-with-current-roles-and-state) | An administrator manages accounts with current roles and state | Supported | Accounts and sign-in clients |
| [F-A05](#f-a05-a-pending-person-can-request-approval-by-email) | A pending person can request approval by email | Supported | Accounts and sign-in clients |
| [F-A06](#f-a06-a-person-signs-in-with-a-local-password-without-sending-it-to-the-server) | A person signs in with a local password without sending it to the server | Supported | Accounts and sign-in clients |
| [F-A07](#f-a07-a-signed-in-person-changes-their-password-and-can-move-to-a-new-opaque-setup) | A signed-in person changes their password and can move to a new OPAQUE setup | Supported | Accounts and sign-in clients |
| [F-A08](#f-a08-microsoft-entra-id-authenticates-with-an-api-access-token) | Microsoft Entra ID authenticates with an API access token | Supported | Accounts and sign-in clients |
| [F-A09](#f-a09-openid-connect-providers-exchange-a-bound-id-token-for-an-rsauth-session) | OpenID Connect providers exchange a bound ID token for an RSAuth session | Supported | Accounts and sign-in clients |
| [F-A10](#f-a10-a-trusted-web-proxy-can-exchange-its-identity-assertion-for-a-session) | A trusted web proxy can exchange its identity assertion for a session | Supported | Accounts and sign-in clients |
| [F-A11](#f-a11-a-person-signs-in-with-a-code-or-link-sent-to-their-email) | A person signs in with a code or link sent to their email | Supported | Accounts and sign-in clients |
| [F-A12](#f-a12-a-signed-in-account-can-verify-change-or-remove-its-email-address) | A signed-in account can verify, change, or remove its email address | Supported | Accounts and sign-in clients |
| [F-A13](#f-a13-a-verified-email-can-recover-a-forgotten-local-password) | A verified email can recover a forgotten local password | Supported | Accounts and sign-in clients |
| [F-A14](#f-a14-an-administrator-can-invite-or-replace-a-local-password-by-issuing-enrollment) | An administrator can invite or replace a local password by issuing enrollment | Supported | Accounts and sign-in clients |
| [F-A15](#f-a15-people-recover-only-through-a-remaining-proof-the-deployment-accepts) | People recover only through a remaining proof the deployment accepts | Supported | Accounts and sign-in clients |
| [F-A16](#f-a16-local-sign-in-supports-totp-and-role-required-mfa-enrollment) | Local sign-in supports TOTP and role-required MFA enrollment | Supported | Accounts and sign-in clients |
| [F-A17](#f-a17-security-keys-and-standalone-passkeys-serve-distinct-sign-in-roles) | Security keys and standalone passkeys serve distinct sign-in roles | Supported | Accounts and sign-in clients |
| [F-A18](#f-a18-recovery-codes-and-administrator-mfa-resets-have-separate-authority) | Recovery codes and administrator MFA resets have separate authority | Supported | Accounts and sign-in clients |
| [F-A19](#f-a19-sensitive-operations-can-ask-for-recent-authentication-or-higher-assurance) | Sensitive operations can ask for recent authentication or higher assurance | Supported | Accounts and sign-in clients |
| [F-A20](#f-a20-a-person-can-sign-out-and-revoke-their-own-sessions) | A person can sign out and revoke their own sessions | Supported | Accounts and sign-in clients |
| [F-A21](#f-a21-a-native-or-command-line-client-can-get-a-session-through-browser-approval) | A native or command-line client can get a session through browser approval | Supported | Accounts and sign-in clients |
| [F-A22](#f-a22-personal-access-tokens-authenticate-explicitly-scoped-service-requests) | Personal access tokens authenticate explicitly scoped service requests | Supported | Accounts and sign-in clients |
| [F-A23](#f-a23-a-client-can-exchange-recent-interactive-access-for-a-self-revocable-read-credential) | A client can exchange recent interactive access for a self-revocable read credential | Supported | Accounts and sign-in clients |
| [F-A24](#f-a24-public-requests-and-proof-attempts-are-throttled-independently) | Public requests and proof attempts are throttled independently | Supported | Accounts and sign-in clients |
| [F-V01](#f-v01-encrypted-storage-starts-with-the-first-vault) | Encrypted storage starts with the first vault | Supported | Connected vault and sharing clients |
| [F-V02](#f-v02-a-device-recognizes-whether-it-can-safely-use-a-vault) | A device recognizes whether it can safely use a vault | Supported | Connected vault and sharing clients |
| [F-V03](#f-v03-passphrases-and-saved-recovery-keys-unlock-locally) | Passphrases and saved recovery keys unlock locally | Supported | Connected vault and sharing clients |
| [F-V04](#f-v04-webauthn-prf-security-keys-can-unlock-a-vault) | WebAuthn PRF security keys can unlock a vault | Supported | Connected vault and sharing clients |
| [F-V05](#f-v05-password-sign-in-can-also-unlock-a-vault) | Password sign-in can also unlock a vault | Supported | Connected vault and sharing clients |
| [F-V06](#f-v06-a-full-sign-in-opens-a-server-readable-vault-on-a-new-device) | A full sign-in opens a server-readable vault on a new device | Supported | Connected vault and sharing clients |
| [F-V07](#f-v07-browser-and-native-clients-share-vault-formats) | Browser and native clients share vault formats | Supported | Connected vault and sharing clients |
| [F-V08](#f-v08-a-second-device-can-open-a-device-only-vault-by-qr-transfer) | A second device can open a device-only vault by QR transfer | Supported | Connected vault and sharing clients |
| [F-V09](#f-v09-slot-changes-require-current-possession) | Slot changes require current possession | Supported | Connected vault and sharing clients |
| [F-V10](#f-v10-the-encryption-setting-changes-which-devices-and-servers-can-open-data) | The encryption setting changes which devices and servers can open data | Supported | Connected vault and sharing clients |
| [F-V11](#f-v11-key-rotation-keeps-old-records-available-during-migration) | Key rotation keeps old records available during migration | Supported | Connected vault and sharing clients |
| [F-V12](#f-v12-starting-over-creates-a-new-vault-generation) | Starting over creates a new vault generation | Supported | Connected vault and sharing clients |
| [F-V13](#f-v13-server-readable-keys-can-be-opened-for-authorized-application-jobs) | Server-readable keys can be opened for authorized application jobs | Supported | Connected vault and sharing clients |
| [F-V14](#f-v14-records-are-encrypted-and-bound-to-their-application-context) | Records are encrypted and bound to their application context | Supported | Connected vault and sharing clients |
| [F-V15](#f-v15-encrypted-attachments-stream-independently-of-record-keys) | Encrypted attachments stream independently of record keys | Supported | Connected vault and sharing clients |
| [F-V16](#f-v16-sharing-identities-support-comparison-and-key-change-handling) | Sharing identities support comparison and key-change handling | Supported | Connected vault and sharing clients |
| [F-V17](#f-v17-collections-keep-independent-keys-across-nested-placement) | Collections keep independent keys across nested placement | Supported | Connected vault and sharing clients |
| [F-V18](#f-v18-invitations-accepted-access-and-departures-are-distinct) | Invitations, accepted access, and departures are distinct | Supported | Connected vault and sharing clients |
| [F-V19](#f-v19-application-records-and-sharing-changes-can-commit-together) | Application records and sharing changes can commit together | Supported | Connected vault and sharing clients |
| [F-V20](#f-v20-authorized-server-jobs-can-share-and-renew-server-readable-groups) | Authorized server jobs can share and renew server-readable groups | Supported | Connected vault and sharing clients |
| [F-V21](#f-v21-trusted-group-reads-preserve-checked-history-and-record-boundaries) | Trusted group reads preserve checked history and record boundaries | Supported | Connected vault and sharing clients |
| [F-V22](#f-v22-a-retained-native-snapshot-can-repair-a-record-cache) | A retained native snapshot can repair a record cache | Supported | Connected vault and sharing clients |
| [F-V23](#f-v23-an-approved-portable-checkpoint-can-initialize-a-native-device) | An approved portable checkpoint can initialize a native device | Supported | Connected vault and sharing clients |
| [F-V24](#f-v24-restored-sharing-state-triggers-an-explicit-resync) | Restored sharing state triggers an explicit resync | Supported | Connected vault and sharing clients |
| [F-V25](#f-v25-a-device-verifies-a-checkpoint-publishers-signed-approval) | A device verifies a checkpoint publisher’s signed approval | Supported | Device-only vaults with checked governing ancestry |
| [F-R01](#f-r01-recover-an-unverifiable-group-into-the-same-collection) | Recover an Unverifiable Group Into the Same Collection | Required | See the approved outcome |
| [F-R02](#f-r02-authenticate-a-checkpoint-publisher-from-checked-sharing-state) | Authenticate a Checkpoint Publisher From Checked Sharing State | Required | See the approved outcome |
| [F-R03](#f-r03-support-native-windows-vault-authenticators) | Support Native Windows Vault Authenticators | Required | See the approved outcome |
| [F-R04](#f-r04-expand-verified-vault-authenticator-compatibility) | Expand Verified Vault Authenticator Compatibility | Required | See the approved outcome |
| [F-R05](#f-r05-offer-an-additional-authenticator-algorithm) | Offer an Additional Authenticator Algorithm | Required | See the approved outcome |
| [F-R06](#f-r06-adopt-a-supported-hybrid-password-suite-when-available) | Adopt a Supported Hybrid Password Suite When Available | Required | See the approved outcome |
| [F-R07](#f-r07-require-hybrid-provider-tls-by-default-after-interoperability) | Require Hybrid Provider TLS by Default After Interoperability | Required | See the approved outcome |
| [F-R08](#f-r08-apply-the-compatibility-promise-from-version-10) | Apply the Compatibility Promise From Version 1.0 | Required | See the approved outcome |

## Integration, Operations and Data

### F-S01 Compose and Start an Isolated Installation

**Supported.** The Rust facade constructs the service from chosen configuration and a PostgreSQL pool, or from caller-supplied ports. The app can call it without HTTP. Axum and TypeScript support are optional. Default build features contain password, email and PostgreSQL support. The default runtime sign-in selection is password. Building email support alone does not enable email sign-in or send mail. An omitted sign-in feature supplies no implementation or route. A feature compiled in but turned off at startup supplies no active service, routes or provider calls.

The runtime method names are `password`, `email`, `passkey`, `microsoft`, `oidc`, `google`, `apple`, `okta`, `auth0` and `forward`. Configuration can be built directly or parsed from environment names, with an explicit allowlist for additional app-owned `AUTH_*` names. Reject ineffective or unknown library settings and report invalid or missing settings at startup. A method whose required verifier, storage, cipher, mailer or other port is missing cannot start. Allow callers to supply their own ports and source of provider documents or keys. Those adapters must preserve the service's transactional and authorization guarantees. Testing adapters can provide a clock, tokens, mail, stores and method fakes without production network calls.

The application's own public URL is generally required for origin-bound sign-in. It is omitted only for the supported provider-only subset of Microsoft and forward authentication, without security keys or mail signup requiring a public URL. Provision the persistent server encryption key for the built-in PostgreSQL adapter, and the separate password or MFA key when their enabled methods require them. Default end-to-end onboarding is opt-in and requires the host to affirm that all onboarding clients display recovery material. Mounting auth libraries in two apps never creates cross-application access. Each app owns its database or isolated installation.

**Acceptance examples.** A password-only deployment starts without contacting identity providers and has no passkey route. Enabling a method absent from the build, supplying a setting that the deployment would ignore, or omitting its required port fails startup. An application-owned environment name explicitly registered with the parser is accepted without turning it into a library setting.

### F-S02 Install and Check the Authentication Schema

**Supported.** With the PostgreSQL integration, run the embedded migrations before starting requests and before the app's own migrations that reference the account table. Authentication tables and migration history are isolated under `auth`. Application migrations have a separate ledger. An advisory lock serializes migration callers, and a matching applied migration is not applied twice. An applied revision unknown to the build or a changed checksum fails. The nonmutating schema check identifies pending or failed, changed and unknown migrations. Pool-backed startup rejects incompatible schemas. Schema checks and migration failures surface separately from caller authentication failures.

The supported database surface consists of account UUID references, session ID references with delete cascade, vault account ID references, case-insensitive username batch lookup returning account ID and active status, and operator account unlock by ID that includes its devices. A dependent session row is removed when the session ends and its parent row is deleted. Referencing vault-owned data without a deletion rule can prevent start-over. Use the service APIs for other account and sharing mutations. Internal columns, checks and table layouts are outside the compatibility contract. Keep the install's database and security configuration consistent with the running build. Before 1.0.0 a migration change may require rebuilding the auth schema according to that release's instructions. A rebuild is an operator action with backups and application coordination.

**Acceptance examples.** Two successful startup migrations leave one ledger entry per revision. A database ahead of an older binary fails its compatibility check. A foreign key may prevent deleting an account while the application retains a required associated row.

### F-S03 Mount Optional HTTP Routes and Protect App Requests

**Supported.** The axum adapter mounts the common account, authentication, vault, sharing and administrator routes and adds feature-specific routes only when enabled. It contributes an OpenAPI description that the application can merge with its own. It supplies typed request and response adapters and authenticated and optional caller extractors. A route with a caller extractor but no guard fails with an internal wiring error and records a diagnostic. A framework-independent caller can extract the bearer, build client context and call equivalent services.

The normal guard admits approved users, optionally requires a minimum role, and can explicitly let pending accounts reach a narrow app flow. An optional guard admits anonymous requests and treats invalid or disabled credentials or disallowed pending callers as absent. Backend failures remain failures. A service-token guard is a separate scoped mode and still applies the account's current role. Session-only routes refuse scoped bearers. Application resource access is checked separately. Public endpoints can impose request limits without requiring authentication.

The bearer grammar requires a single valid bearer credential. Resolve the socket peer address first. Only a configured trusted proxy can supply forwarding hops. Read every forwarding header in order, walking from the right until a hop is untrusted or malformed. Ignore further client-supplied hops. With no socket address, report unknown IP and omit per-IP counters. Request correlation identifiers are bounded. IDs are echoed when accepted and carry no authorization.

**Acceptance examples.** A valid manager can reach a route requiring manager, an ordinary user receives forbidden and an anonymous caller receives unauthorized. A pending user reaches the explicitly pending welcome handler but not the protected widget list. A public caller supplying a forwarded address directly is still identified by the socket peer.

### F-S04 Bound Request Bodies and Handle Transport Failures

**Supported.** Protected non-streaming routes check the bearer before reading the request body and verify access again after receiving it before the operation starts. A client that loses access while sending a body gets refused. The default framework body limit is 2 MiB unless an outer limit changes it, public auth routes use 64 KiB, and large vault or sharing routes declare larger bounded limits for their allowed payloads. For body receipt the protected guard has a 60-second limit. While one request already holds a body for an account, the aggregate held bodies are bounded at 32 MiB. A single request is still bounded by its route. A streaming route checks headers and leaves receipt, the deadline and the final pre-mutation verification to the host handler. Do not use the streaming mode to commit a change using only a previously verified header.

The standard failure response has a safe human-readable `error` and usually a stable machine `code`. It can include the failing `field`, structured `details` and `requestId`. Recognize auth, permission, challenge state, conflicts, limits and validation failures by code, not by wording. Missing or invalid authentication is unauthorized, role or disallowed pending status is forbidden, bad input is a validation response, temporary limits can carry retry information, and detected server failures do not expose their private cause. The OAuth device forms use their own standard OAuth body and statuses. JSON endpoints reject unexpected shapes rather than using them as input. Private responses are protected against caching by the adapter. Applications set whole-request and database deadlines and should not assume cancellation means a completed write rolled back.

**Acceptance examples.** A session revoked before a held-back body completes cannot perform the requested mutation. Parallel buffered bodies beyond the aggregate limit get a rate-limit response. A route using a streaming upload checks the still-current credential before replacing an existing file.

### F-S05 Use the Rust, TypeScript and WebAssembly Integration Surfaces

**Supported.** The curated Rust facade exposes runtime services, optional native-client helpers and the HTTP adapter. Hosts choose platform dependencies using build features. The core service interface stays independent of HTTP infrastructure. TypeScript contracts contain typed requests and responses, validation schemas, route names and client helpers, including role ordering and selected auth protocols. They derive their DTOs from the Rust shapes. Integrators use one documented contract version in a deployment. The role schema rejects unknown values. Enum-choice lists filter unknown elements. For an unparsed role passed to the role helper, an unknown caller role falls back to user privilege and an unknown required role is never satisfied.

The browser vault package runs Rust cryptographic operations in WebAssembly, uses the browser's randomness and WebAuthn, and leaves backing storage, networking and UI to its host. It is built from the checkout with a matching Wasm toolchain before installation. Applications that ship Rust within their own WebAssembly can use the vault through the Rust client API. Native support depends on the selected integration and actual authenticator. No Node adapter substitutes for the server library. Usable browser or native features do not imply that a separate app UI ships here.

**Acceptance examples.** A non-axum integration can sign in and enforce roles using ordinary functions. A browser can build a supported vault request from the shipped contracts and open records without running a Node server. Unknown future role values do not accidentally imply administrator rights.

### F-S06 Deliver Mail Through an Injected or Built-In Transport

**Supported.** The host provides a mailer for enabled mail flows. Choose a custom service or the optional SMTP adapter, configured separately from core parsing. The SMTP adapter accepts a server URL, sender mailbox and optional reply mailbox. The default per-send or startup-check timeout is 10 seconds (configurable 1–120). Startup connection testing is off unless requested. The TLS modes are implicit TLS, required STARTTLS, and explicitly allowed local plaintext or opportunistic transport. Without the explicit allowance, refuse an insecure transport. With no SMTP URL or development log mode, other SMTP settings that would have no effect are refused. Log mode sends no mail and must be used only in development. Sender/transport misconfiguration is an operator startup or delivery failure, never proof of a successful mail delivery.

The auth flows distinguish a queued delivery from receipt. Enumeration-resistant flows can give a generic acknowledgment whether or not an eligible recipient exists. A later mail failure is logged safely, and code validation, expiry and resend policy still apply. Production security logs do not contain the code or link. Bundled SMTP log mode records recipient, purpose and subject only. The separate example development flag can reveal codes and links and belongs in disposable local environments.

**Acceptance examples.** Required TLS refuses a plain local connection until explicitly allowed for testing. Setting reply-to without a transport is rejected. The log adapter emits a development message without reaching a mail server.

### F-S07 Run Maintenance and Drain Pending Work

**Supported.** The library offers maintenance calls and runs no deployment-wide scheduler of its own. The host periodically calls expiry collection, commonly hourly. It returns the count of removed rows and cleans applicable expired sessions, sign-in and lockout data, mail and replay state, unconfirmed or expired factor challenges, passkey ceremonies, password exchange state and enrollments, and expired scoped credentials. Some short-lived flows also clear expired state while serving the next request. A credential can fail because it expired even before cleanup deletes it. Managers and applications still control business data retention.

The optional server-readable renewal job is invoked by the host. Run with the default app scheduler rather than granting the job an interactive session. It finds due groups, chooses available managers with server-readable vaults, commits authorized batches, and returns counts of saved batches and failures. It skips other accounts instead of stopping the whole scan on one bad group. It remembers progress within the running service and attempts a failing account at most three consecutive times before waiting for another change, with a bound of 1,000 retry entries. It does not unlock end-to-end-only vaults. Job permissions are checked against the opened key and live state when committing, including when the app uses a caller-owned transaction.

Applications drain pending work when shutting down. Draining waits for work already started, with a caller-provided time limit and a result indicating whether it finished. It does not make an in-process task a durable delivery queue. If a request finishes reading and begins a mutation, the host must account for a successful operation even when the reply is lost or a request deadline expires.

**Acceptance examples.** Expired sessions fail before a purge and their rows can then be counted in purge. An account whose vault became end-to-end-only cannot be processed by a stale server job. One failing group does not block independent renewals.

### F-S08 Protect, Rotate and Recover Server-Held Encryption Material

**Supported.** Built-in server-side encryption protects copied database values using a 32-byte server key, encoded as base64url. Display names and every copy of a data key the server is allowed to hold are sealed at rest. The library exposes sealing and keyed exact-lookup helpers to applications. The seal binds the version, key identifier, field purpose, and row identity. Copying bytes to a different purpose or owner fails validation. Exact lookup hashes expose equality within the same field and require application authorization after lookup. Database operators with the running service key can read these values.

A previous server key permits rolling replacement. Startup refuses a previous value that is invalid, equals the current key or has no current counterpart. New writes use the current value. Reads use the encoded key identifier. Application and display-name resealing walks supported plain tables, at most 100 rows per transaction, locks rows and skips locked records. It rejects special storage such as views or inherited or partitioned tables. Progress reports resealed values, errors and remaining uses. Exact lookup hashes cannot be reworked without the original input. Use both keys while rolling over, then wait for their data to be regenerated or expire. Retire the previous value only after instances and data have caught up. Preserve keys needed for old backups separately from those backups.

A lost server key does not remove existing sign-in records. A name that cannot be opened falls back to the username and records a diagnostic. Changing it recreates its seal. A stale server slot can be repaired by a device that still holds the account key. Unrecoverable values remain unavailable. The OPAQUE and MFA keys have separate lifecycles and failure modes.

**Acceptance examples.** A name sealed under a previous key reads during migration and reseals under the new value. Copying one person's sealed name to a different account does not disclose that name. An account with an inaccessible server copy remains sign-in capable but needs a surviving unlock path to recover vault data.

### F-S09 Back Up and Restore Without Reviving Revoked Access

**Supported.** The operator owns backups of application records and the auth schema. Preserve the installed password setup, server encryption and MFA keys separately from the database. Keep applicable old keys for backups encrypted under them. A database dump cannot recreate a lost signing, login or encryption secret. Backups retain the information present when they were made.

Restore while listeners and jobs are stopped. Before reopening, call the restore invalidation inside a caller-owned transaction alongside app cleanup. End sessions, scoped access tokens and unfinished sign-ins and approvals, revoke enrollment links and advance account access cutoffs without decreasing any later cutoff. Pending signup details can survive without their active approvals. Passwords, confirmed authenticators, passkeys and other retained factor enrollments remain. Keep in-use provider replay markers until expiry. Applications apply their own credential cleanup. On every use of a lasting app credential, require an active account and a credential issued strictly after the account cutoff. A credential issued at that exact instant is refused. Normal session logout and revocation leave this cutoff in place. The operation reports invalidation counts. A repeated committed invalidation is safe and produces another current history.

Issue a new sharing history so caches cannot silently resume an old position. Verify or explicitly review the restored state before using device-side trust. Preserve previous local data until the application can safely reconcile it. Trusted owner recovery of an unverifiable group under the same identity remains a separate requirement.

**Acceptance examples.** A session or read credential from before the restore no longer authenticates. A password and retained factors can support a fresh sign-in. A device on the previous sharing history reports a restore and does not silently mark the old inventory current.

### F-S10 Disclose Data Visibility and Record Safe Diagnostics

**Supported.** Readable server metadata includes account IDs and roles, usernames, email and address confirmation, identity links, account states and timestamps, device and session metadata, limits and failures, token names, scopes and dates, sharing relationships, membership, invitations, positions, access departures, vault slot labels and key IDs. Mail requests keep enough metadata to deliver and apply quotas. Hash bearer secrets, device and enrollment codes, replay markers, and recovery-code verifiers appropriately so ordinary database reads do not recover them. Authenticator private keys stay with the device. A database stores the password protocol record. Its corresponding server setup must be protected independently. Server-sealed profile and account copy material is recoverable by the configured service when it has the key.

Application record bodies and file contents can be end-to-end encrypted with their keys held only by approved devices. The server still observes group placement, record association, timestamps, key identifiers and size information. Record padding hides exact sizes within its step. File size is visible within format overhead. A server-readable slot grants decryption capability to the service and therefore cannot provide the same privacy. An operator controlling the server can delete or withhold data. The library cannot guarantee availability nor forcibly erase material retained by a removed participant.

Applications install their log subscriber, deploy with secret redaction, and define request logging and customer notices. The library emits structured events for such outcomes as validation, sign-ins, locks, mutations, group operations and timeouts. Do not record bearer material, hashes, provider tokens, codes, private keys or encrypted request URLs in ordinary logs. A generated first-administrator setup secret is a documented exception until configured by the operator. A purpose-built development mail logger may explicitly display message content.

**Acceptance examples.** An operator reading a database copy sees a username and group membership but cannot use a stored token hash as the bearer. An administrator can revoke an account. Decrypting its end-to-end application data still requires a key. A support report can use a request ID without disclosing credential data.

### F-S11 Run the Example Integration and Developer Commands

**Supported.** The example server reads `DATABASE_URL`, built-in auth settings and `EXAMPLE_ADDR` (default `127.0.0.1:3100`). It runs auth and example migrations before serving, exposes a health response, merges auth and example OpenAPI at `/api/openapi.json`, and mounts the app under `/api`. Protected widgets demonstrate normal approved-user access. Welcome admits pending users and returns the username and pending flag. The example mailer masks recipients and shows subject by default, with explicit `EXAMPLE_DEV_MAIL_LOG=true` to reveal mail links and codes for development. It uses five serving connections, a three-second connection acquisition limit, a five-second SQL timeout, a 30-second request timeout, hourly purging and at most ten seconds to drain mail at shutdown. It is a reference app, not a production operator CLI.

The encrypted collections example routes sharing changes through its own collection batch. It creates, updates or removes app collection rows and stores the sharing receipt in the same transaction. Direct posting to the generic sharing-change path is refused in this app configuration. Its record write checks accepted group access under a lock, requires the current write key and a nonempty encoded encrypted envelope, and uses record IDs of 1–128 bytes. Writes upsert by collection and record ID. Reads require accepted access and return up to 500 records ordered by ID with an exclusive `after` cursor. Any failed group or application write leaves the batch uncommitted.

The repository tools support preparing dependencies, starting and waiting for a disposable local PostgreSQL instance, stopping it and explicitly resetting its data, running the example, generating TypeScript contracts, compiling the browser vault, checking installable packages, testing, linting, checking module boundaries and auditing dependencies. `make example` defaults to the local example database on port 5433. Database reset and the clean target delete local test data and are separate actions from startup. There is no independent production process to configure or deploy from this repository.

**Acceptance examples.** Health responds while anonymous widget access fails. An authenticated pending account sees its waiting status. A collection mutation followed by a failing example row operation leaves the previous state. A member with an older group key can read allowed historical ciphertext but cannot commit a new record under that key.

### F-S12 Configure Feature Policies and Integration Defaults

**Supported.** This inventory records the environment-compatible settings. An equivalent configuration mechanism must preserve these defaults, validation and relationships. Methods and features gate their respective settings. A setting from a disabled feature produces a configuration error. Blank values are treated as unset. List inputs are comma-separated where a list is accepted. Build and deployment follow the same public origin and keys across instances. Known orchestrator-injected service metadata and explicitly allowlisted app settings are ignored by the library's unknown-key check.

| Setting | Default | Meaning |
| --- | --- | --- |
| `AUTH_METHODS` | `password` (required in a build without the `password` feature) | Enabled sign-in methods, comma-separated: `password`, `microsoft`, `oidc`, `google`, `apple`, `okta`, `auth0`, `email`, `passkey`, `forward` (for example `password,oidc`), each only if the build has its feature. A method that is off has no routes and its tokens are refused unread |
| `AUTH_PUBLIC_URL` | required unless the only methods are `microsoft` and `forward`, without security keys and self-signup | The public lowercase origin clients reach. It uses HTTPS except for local loopback HTTP. A sign-in is made for it |
| `AUTH_OPAQUE_KEY` | required while `password` is enabled | The OPAQUE server setup, `opaque-v1:` and base64url. Password sign-in is OPAQUE only |
| `AUTH_OPAQUE_KEY_PREVIOUS` | unset | The setup `AUTH_OPAQUE_KEY` replaced, while records still move off it. Startup refuses it when unreadable, of another suite, equal to the current setup, or set while password sign-in is off |
| `AUTH_PASSWORD_MIN_LENGTH` | `15` | The fewest characters of a new password, 8 to 64. `GET /auth/setup` answers it as `passwordMinLength`, and clients check it (read only while password sign-in is on) |
| `AUTH_OPAQUE_ENROLL_HOURS` | `72` | How long an enrollment link from an administrator stays valid, 1 to 720 hours (read only while `password` is enabled) |
| `AUTH_REGISTRATION` | `off` | While `password` is enabled: password sign-ups after the first (administrator) account: `off`, `pending` (the account waits for an administrator's approval), or `open` |
| `AUTH_SETUP_TOKEN` | random, logged once at startup | Token required for the first registration (16 or more characters, no whitespace) |
| `AUTH_ENCRYPTION_KEY` | required with PostgreSQL storage | 32 random bytes as base64url, shared by every instance of the installation, kept in the secret store. Seals display names, server-readable vault key copies and application values. |
| `AUTH_ENCRYPTION_KEY_PREVIOUS` | unset | The key `AUTH_ENCRYPTION_KEY` replaced, while values still move off it. Startup refuses it when unreadable, equal to the current key, or set without it |
| `AUTH_SESSION_TTL_DAYS` | `30` | Sliding session lifetime (this and the next while a method other than `microsoft` is enabled) |
| `AUTH_SESSION_MAX_DAYS` | `90` | Absolute session lifetime (at least the TTL) |
| `AUTH_TRUSTED_PROXIES` | empty | Comma-separated IPs or CIDRs (no `/0`) whose `X-Forwarded-For` is trusted |
| `AUTH_LOCKOUT_THRESHOLD` | `5` | While `password` is enabled, as the next two: wrong passwords in a row before the account locks |
| `AUTH_LOCKOUT_MINUTES` | `15` | First lockout length (doubles each time) |
| `AUTH_LOCKOUT_MAX_MINUTES` | `60` | Longest lockout (at least the first) |
| `AUTH_IP_FAILURE_LIMIT` | `30` | Failed logins per client IP per 15 minutes |
| `AUTH_RATE_LIMIT_PER_MINUTE` | `60` | Requests per client IP per minute to the public auth routes |
| `AUTH_ACCESS_TOKENS` | `false` | Turns on personal access tokens for service clients: `auth.access_tokens()`, the `/auth/tokens` routes, and storage access |
| `AUTH_READ_CREDENTIALS` | `false` | Turns on read credentials, independently of personal access tokens |
| `AUTH_ACCESS_TOKEN_MAX_DAYS` | `365` | While either token feature is on: longest lifetime a new credential may ask for (1 to 3650 days) |
| `AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE` | `true` | While `AUTH_ACCESS_TOKENS` is on: every added or removed second factor ends the account's access tokens. `false` lets the person choose with each change |
| `AUTH_SIGNUP_LINK_URL` | none | Turns on self-signup notifications: your decision page for the mailed Approve and Reject links |
| `AUTH_SIGNUP_NOTIFY` | active administrators with a verified address | Override the recipient list with explicit mailboxes. If none is configured or eligible, log `rsauth.signup.nobody-to-notify` and notify nobody. |
| `AUTH_SIGNUP_TTL_DAYS` | `7` | How long the approval links work |
| `AUTH_SIGNUP_PER_HOUR` / `AUTH_SIGNUP_IP_PER_HOUR` | `20` / `3` | Requests per hour in all that are mailed, each to every recipient. The second number limits requests per client IP per hour |
| `AUTH_RECENT_SIGNIN_MINUTES` | `10` | Recency window in minutes, 1 to 1440, for sensitive changes and confirmation of the current password. A stale session receives `REAUTH_REQUIRED`. |
| `AUTH_END_TO_END_BY_DEFAULT` | `false` | New accounts start with end-to-end encryption: their first vault has no server slot. `build()` refuses it until the application calls `clients_show_recovery_key()` |
| `AUTH_MICROSOFT_TENANT_ID` | required | Directory tenant GUID. Refuse `common` and `organizations`. |
| `AUTH_MICROSOFT_CLIENT_ID` | required | Application (client) id, a GUID |
| `AUTH_MICROSOFT_CLOUD` | `global` | `global` (`login.microsoftonline.com`), `us-government` (`login.microsoftonline.us`), or `china` |
| `AUTH_MICROSOFT_AUDIENCES` | empty | Extra accepted `aud` values besides the client id and `api://<client-id>` |
| `AUTH_MICROSOFT_CLIENTS` | empty | Application (client) ids of the apps allowed to call the API (the token's `azp`), for example the web app's registration. Empty allows every app the tenant consented to |
| `AUTH_MICROSOFT_SCOPE` | `access_as_user` | The scope every token must list in `scp` |
| `AUTH_MICROSOFT_NEW_ACCOUNTS` | `pending` | `pending`: a first sign-in creates an account that waits for approval, `active`: it can use the application at once |
| `AUTH_OIDC_ISSUER` | required | The provider's issuer URL, exactly as its discovery document and tokens state it (`https`, `http` only to `localhost`, `127.0.0.1`, or `[::1]`) |
| `AUTH_OIDC_CLIENT_ID` | required | The client id registered at the provider. Every ID token must name it in `aud` |
| `AUTH_OIDC_CLIENTS` | empty | Other client ids, such as those of mobile apps (at most 16): an ID token must name one of the client ids in `aud` |
| `AUTH_OIDC_NAME` | `OpenID Connect` | The provider's name for sign-in buttons, returned by `GET /auth/setup` |
| `AUTH_OIDC_ALGORITHMS` | `RS256,ES256` | Accepted signature algorithms: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `EdDSA`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`. `none` and `HS*` are always refused |
| `AUTH_OIDC_CLOCK_SKEW_SECS` | `60` | Allowed clock difference for `exp`, `nbf`, and `iat` (0 to 600) |
| `AUTH_OIDC_KEYS_URL` | empty | Only for providers that publish their keys on another origin than the issuer: the exact `jwks_uri` to trust |
| `AUTH_OIDC_NEW_ACCOUNTS` | `pending` | `pending`: a first sign-in creates an account that waits for approval, `active`: it can use the application at once |
| `AUTH_OIDC_ISSUER_ALIASES` | empty | Other `iss` values to accept, for providers that write their issuer in more than one form (at most 4). Accounts stay linked under `AUTH_OIDC_ISSUER` |
| `AUTH_OIDC_HOSTED_DOMAINS` | empty | Domains the ID token's `hd` claim must name (at most 32, any letter case). With a configured list, a token without `hd` or with another domain is refused |
| `AUTH_GOOGLE_CLIENT_ID` | required | The web client id. Returned by `GET /auth/setup` for the sign-in button |
| `AUTH_GOOGLE_CLIENTS` | empty | Other client ids of the same project (at most 16): an ID token must name one of the client ids in `aud`, and its `azp`, when set, must be one too |
| `AUTH_GOOGLE_HOSTED_DOMAINS` | empty | Domains the `hd` claim must name (at most 32, any letter case). With a configured list, consumer accounts (no `hd`) and other domains are refused |
| `AUTH_GOOGLE_NEW_ACCOUNTS` | `pending` | `pending` or `active`: what a first Google sign-in creates |
| `AUTH_APPLE_CLIENT_ID` | required | The Services ID of the web app (or the bundle id when there is no web app). Returned by `GET /auth/setup` |
| `AUTH_APPLE_CLIENTS` | empty | Other client ids (at most 16), usually the bundle ids of the apps. An identity token must name one of the client ids in `aud` |
| `AUTH_APPLE_NEW_ACCOUNTS` | `pending` | `pending` or `active`: what a first Apple sign-in creates |
| `AUTH_OKTA_ISSUER` | required | The issuer URL the client signs in with, exactly as its ID tokens write `iss`: the organization (`https://example.okta.com`, or its custom domain) or a custom authorization server (`https://example.okta.com/oauth2/default`). Returned by `GET /auth/setup` |
| `AUTH_OKTA_CLIENT_ID` | required | The client id of the app integration. Returned by `GET /auth/setup` |
| `AUTH_OKTA_CLIENTS` | empty | Other client ids (at most 16): an ID token must name one of the client ids in `aud` |
| `AUTH_OKTA_NEW_ACCOUNTS` | `pending` | `pending` or `active`: what a first Okta sign-in creates |
| `AUTH_AUTH0_DOMAIN` | required | Tenant domain or custom sign-in domain without a scheme or path. |
| `AUTH_AUTH0_CLIENT_ID` | required | The client id of the application. Returned by `GET /auth/setup` |
| `AUTH_AUTH0_CLIENTS` | empty | Other client ids (at most 16): an ID token must name one of the client ids in `aud` |
| `AUTH_AUTH0_NEW_ACCOUNTS` | `pending` | `pending` or `active`: what a first Auth0 sign-in creates |
| `AUTH_FORWARD_PROVIDER` | required | The name accounts are linked under, for example `authelia` (lowercase letters, digits, `.`, `_`, `-`). Changing it gives everyone new accounts |
| `AUTH_FORWARD_PROXIES` | required | Addresses or ranges of the reverse proxy that talks to the API (1 to 16, no `/0`). Only a connection from one of them may assert a user |
| `AUTH_FORWARD_USER_HEADER` | `Remote-User` | The header that names the signed-in user, the stable subject accounts are linked by |
| `AUTH_FORWARD_NAME_HEADER` | `Remote-Name` | The header with the person's display name, which seeds a new account |
| `AUTH_FORWARD_NEW_ACCOUNTS` | `pending` | `pending`: a first sign-in creates an account that waits for approval, `active`: it can use the application at once |
| `AUTH_SMTP_URL` | none | Configure the host and credentials. Use `smtps://` for implicit TLS, normally port 465, or `smtp://` with `tls=required` for STARTTLS, normally on port 587. Percent-encode reserved credential characters. Unencrypted transport requires the explicit opt-in. |
| `AUTH_SMTP_FROM` | required | The sender, `My App <no-reply@example.com>` or an address |
| `AUTH_SMTP_REPLY_TO` | none | The reply address |
| `AUTH_SMTP_TIMEOUT_SECONDS` | `10` | Longest a mail or the startup check may take, 1 to 120 |
| `AUTH_SMTP_CHECK` | `false` | Connect once at startup, in `SmtpMailer::start` |
| `AUTH_SMTP_ALLOW_PLAIN` | `false` | Accept a URL without TLS, for a mail catcher on the local host. Credentials and codes then cross the network unencrypted |
| `AUTH_SMTP_LOG` | `false` | Development only: log the recipient, purpose, and subject of each mail instead of sending it, never its code or link. No `AUTH_SMTP_URL` then. It warns at startup |
| `AUTH_EMAIL_LINK_URL` | required | The app page for sign-in links. Require HTTPS except on loopback and an address without a fragment. Keep the token in the fragment so it stays out of the server request. |
| `AUTH_EMAIL_SECRET` | required | At least 32 bytes of strong random text shared by every instance. This secret keys the hashes of codes and tokens. Short, repetitive, whitespace-containing and obvious placeholder secrets fail startup. |
| `AUTH_EMAIL_SECRET_PREVIOUS` | empty | The secret before a rotation: challenges issued under it still verify, new ones use `AUTH_EMAIL_SECRET`. To rotate, move the old value here and set a new `AUTH_EMAIL_SECRET` on every instance. Remove this one after `AUTH_EMAIL_TTL_MINUTES`, or after 90 days to keep the known devices |
| `AUTH_PRODUCT_NAME` | empty | Named in the subject and text of the mails ("Your sign-in code for My App"). Without it the mails name no product |
| `AUTH_EMAIL_NEW_ACCOUNTS` | `off` | `off` sends mail only for eligible existing accounts. `pending` creates an account awaiting approval. `open` creates an active account. |
| `AUTH_EMAIL_TTL_MINUTES` | `15` | How long a code and its link work (1 to 60) |
| `AUTH_EMAIL_PER_HOUR` | `5` | Challenges per address per hour from unknown devices, and the same number for each known device, counted in the database. Over the limit no mail is sent (1 to 100). Plus-addressed variants (`jane+tag@example.com`) count against their mailbox (`jane@example.com`). They stay separate addresses otherwise. The same number bounds address changes per account per hour |
| `AUTH_EMAIL_IP_PER_HOUR` | `30` | Starts per client IP per hour on this instance, `429` over it |
| `AUTH_EMAIL_CAPTCHA` | `true` | Requires the challenge answer for configured public email flows before delivery. Disabling it removes this gate. |
| `AUTH_PASSWORD_RECOVERY_URL` | unset | Enables local-password reset with both password and email methods. App recovery page URL has no fragment and uses HTTPS except loopback HTTP. |
| `AUTH_MFA` | false | Enable second factors for local password, email or passkey sign-in. At least one of these methods is required. |
| `AUTH_MFA_KEY` | required with MFA | 32 random bytes as base64url, shared by all instances. Seals TOTP secrets and keys recovery-code hashes. |
| `AUTH_MFA_KEY_PREVIOUS` | unset | Previous MFA key allows old factor material and recovery codes during replacement. |
| `AUTH_MFA_ISSUER` | RSAuth | Authenticator label, at most 64 characters. |
| `AUTH_MFA_REQUIRED_ROLES` | empty | Comma-separated roles requiring an enrolled factor. |
| `AUTH_MFA_CHALLENGE_MINUTES` | 5 | Second-step challenge lifetime, 1 to 30 minutes. |
| `AUTH_MFA_TOTP_SKEW` | 1 | Accepted adjacent TOTP time steps on either side, 0 to 2. |
| `AUTH_MFA_MAX_FAILURES` | 5 | Failed attempts before second-factor lockout, 3 to 10. |
| `AUTH_MFA_LOCK_MINUTES` | 15 | Initial lock duration, 5 to 1440 minutes. Repeated locks double up to one day. |
| `AUTH_MFA_ADMIN_RESET` | false | Allow an administrator to clear another account’s factors using the required recent proof and step-up. |
| `AUTH_MFA_WEBAUTHN` | false | Enable WebAuthn as a second factor when MFA is on and its verifier is available. |
| `AUTH_WEBAUTHN_RP_ID` | required with WebAuthn | Stable relying-party domain, without a scheme or port. Required for passkey sign-in or WebAuthn MFA. |
| `AUTH_WEBAUTHN_RP_NAME` | MFA issuer or RSAuth | Display name of the relying party. |
| `AUTH_WEBAUTHN_ORIGINS` | required with WebAuthn | Comma-separated exact permitted origins, with HTTPS except local development. |
| `AUTH_TLS_HYBRID_ONLY` | false | Provider fetches require TLS 1.3 hybrid X25519 plus ML-KEM-768 when enabled. Default offers hybrid first with compatible fallback. Only applies to enabled network identity providers. |

Builder-only settings also include the failed-login window (15 minutes), session touch cadence (one hour), provider ID token maximum age (10 minutes), and email challenge wrong-attempt ceiling (five). Device sign-in registration and the verification path are configured by the host. Build-time capabilities, store and verifier ports, clock and mailer can be supplied independently of environment parsing.

Provider fetches use platform trust roots or `SSL_CERT_FILE`, honor `HTTPS_PROXY` and `NO_PROXY` for supported HTTP proxies, and do not follow redirects. Respect the issuer, allowed origin and declared key URL. Public discovery and key documents have a 256 KiB limit and a 10-second refresh deadline. Cached keys are fresh for one day, can be used up to three days when refresh fails, and an unknown key triggers at most one such refresh per five minutes. Concurrent callers share one refresh. With no usable keys, failures are retried after a 10-second cooldown. Applications may provide a compatible source instead.

The reviewed server supports Rust 1.94 or newer. Hosted coverage exercises PostgreSQL 16 and 19. Node 22 and the pinned pnpm version run the developer package checks. These are build or verification prerequisites, not additional end-user runtime services.

**Acceptance examples.** Password default starts with the required setup key and an origin. A configured email recovery page with password or email disabled prevents startup. Bad ranges, unsafe origins and ignored settings are reported. A running provider integration can roll signing keys without making every simultaneous request fetch its own copy.

## Account Setup and Administration

### F-A01 The application discovers enabled sign-in and recovery options

**Supported.** Public `GET /auth/setup` reports first-run status, registration mode, enabled sign-in methods, the password minimum, enabled providers' public configuration, and deployment-wide capabilities such as `emailCaptcha`, `passwordRecovery`, `administratorPasswordEnrollment`, and `administratorMfaReset`. The default configured method is password. A method requires its applicable build feature and configuration. Disabled routes are unmounted. The response is independent of any account. A sign-in challenge or the signed-in `GET /auth/me` supplies account-specific MFA state.

**Acceptance.** Compare password-plus-email, email-only, provider-only, and recovery-disabled deployments. Only a configured combination with password, email, a mailer, and a recovery URL advertises email password recovery. Its public capability is identical for a known and an unknown person.

### F-A02 An operator claims the first administrator

**Supported.** While no active administrator exists, the operator can register the first password account with a setup token, or promote the account proved by an enabled email, Microsoft, OpenID Connect, Google, Apple, Okta, Auth0, or forward sign-in using that method's setup route. This can approve a pending account. An email-only first run needs pending or open email account creation to give the operator an account to promote. `AUTH_SETUP_TOKEN` accepts a configured secret of at least 16 characters without whitespace. If omitted while setup is needed, RSAuth generates a token and logs it at startup. Replicas should use one configured secret.

**Acceptance.** Reject an invalid setup token and a provider setup call authenticated through a different method. With the right proof, create an approved administrator, then verify `needsSetup` becomes false and a second claim fails.

### F-A03 Pending accounts get controlled access and an approval decision

**Supported.** Password registration defaults to `off` and can be configured as `pending` or `open` after initial setup. External providers and forward auth default new accounts to pending and can create active accounts. Email defaults to existing accounts only and can be configured for pending or open registration. Pending people can inspect their status and take explicitly allowed actions. Ordinary authorization returns `403 ACCOUNT_PENDING`. A host can opt a route into pending access or use the approval service after its own admission checks. An authorized administrator can approve or reject a pending account. Rejection deletes it.

**Acceptance.** Register under each supported registration mode and check the ordinary guard, the explicit pending guard, and `GET /auth/me`. Approve a pending account and use its existing credential. Reject another and check that its existing local session stops working.

### F-A04 An administrator manages accounts with current roles and state

**Supported.** The roles in increasing order are `user`, `manager`, and `administrator`. A minimum-role check accepts higher roles. Administrator routes list accounts with pagination, read a specific account, change its role, disable or re-enable it, change its display name, or delete it. An administrative account change revokes the target’s existing sessions and service credentials. Signed-in users can change their own display name. Authorization uses the account's current state. The last active administrator is protected against disable, demotion, deletion, and a change that would remove its last enabled sign-in method. Disabling blocks subsequent requests even when the external credential is valid. With automatic provider provisioning, deleting an account can allow its next valid provider sign-in to create a new one.

**Acceptance.** Refuse a non-administrator and a change that would remove the last active administrator. With a valid external bearer, disable its local account and confirm the next protected request fails.

### F-A05 A pending person can request approval by email

**Supported.** With a mailer and `AUTH_SIGNUP_LINK_URL`, `POST /auth/signup` lets a pending account submit an optional contact address and note. Mailing begins only after the request and targets active administrators with verified addresses or configured recipients. An eligible administrator uses the review and decision routes, with the configured MFA policy applying to decisions. The link identifies the requested action and expires after seven days by default. It is single-use for a decision and must be accompanied by administrator authorization. The default hourly budgets are 20 mailed requests globally and three requests per client IP. RSAuth sends a decision notice when an address is available.

**Acceptance.** Submit a request with a pending credential, try the approval link without an administrator, then approve as an eligible administrator and reject a replay. Verify the signup routes are absent when notifications are disabled.

## Sign-In Methods and Passwords

### F-A06 A person signs in with a local password without sending it to the server

**Supported.** Local registration and sign-in use the two-round OPAQUE routes. The browser or Rust client keeps the password local and submits protocol messages. Password deployments configure `AUTH_OPAQUE_KEY` consistently across replicas. The advertised minimum defaults to 15 characters and is configurable from 8 to 64. Password policy is client-enforced because the server receives only OPAQUE protocol messages. Browser clients use the compatible Serenity OPAQUE 1.x defaults and shared password validation. Unknown usernames receive a fake record. Wrong passwords and invalid, expired, or spent login proofs fail with `401 INVALID_CREDENTIALS`. The server's normalized origin binds supported sign-in proofs to the intended deployment. Sign-in can return a session, a second-step challenge, or a challenge to enroll a required factor.

**Acceptance.** Register and sign in with compatible clients. Reject an unknown user, a wrong password, a spent proof, and a proof bound to a different server. Check the registration UI uses the minimum advertised by setup.

### F-A07 A signed-in person changes their password and can move to a new OPAQUE setup

**Supported.** The two password-change routes require the current password, a session, and applicable step-up. On success they replace the password, revoke other sessions and open challenges, revoke service credentials, and remove standalone sign-in passkeys. Operators can rotate `AUTH_OPAQUE_KEY` with one `AUTH_OPAQUE_KEY_PREVIOUS`. A sign-in under the previous setup can offer a short-lived, single-use rekey token. The client proves that sign-in and registers the same password under the current setup without applying a raised registration minimum or expiring other sessions. An administrator can count records by setup. When remaining records lose their setup, people need applicable password recovery.

**Acceptance.** Reject a password change without current proof and verify the new password after an authorized change. Rotate the setup, rekey on a valid old-record sign-in, and verify that the previous record count falls and the rekey cannot be reused.

### F-A08 Microsoft Entra ID authenticates with an API access token

**Supported.** Microsoft clients send their single-tenant Entra v2 API access token on every request. RSAuth validates it for the configured tenant, audience, and delegated scope, with optional authorized-client restrictions. Global, US Government, and China clouds are supported. The default scope is `access_as_user`. Local account identity follows the tenant and object ID, and the method issues no RSAuth session. Token freshness-sensitive operations use `auth_time` when required. Microsoft handles its own login, factor recovery, and logout.

**Acceptance.** Present a valid API token and then one outside the configured tenant, audience, or scope. Change the valid token's profile details without changing its linked principal. In a Microsoft-only configuration, verify local session and password routes are absent.

### F-A09 OpenID Connect providers exchange a bound ID token for an RSAuth session

**Supported.** The client runs the provider's flow and exchanges the resulting ID token and matching server-bound nonce. Generic OIDC supports a configured issuer, optional issuer aliases and audience and hosted-domain settings. It defaults to RS256 and ES256, 60 seconds of clock skew, and a ten-minute ID token age limit. Its signing-key origin must match the issuer or an explicitly configured URL. Google, Apple, Okta, and Auth0 each have a separately enabled method and session route. They validate the issuer, signing key, audience, applicable client constraints, and nonce. Google supports a Workspace hosted-domain allowlist, Apple can accept a web Services ID and native bundle IDs, Okta accepts an organization or configured authorization-server issuer, and Auth0 uses a configured domain and RS256. Accounts are linked by the provider method, issuer, and subject. Provider email can seed profile information and cannot establish an RSAuth verified email or link another account. After exchange, RSAuth controls its own session lifecycle. Provider credential recovery stays at the provider, and provider logout or revocation alone leaves existing RSAuth sessions usable.

**Acceptance.** Run valid and invalid token and nonce tests for the configured providers. Offer Google alongside generic OIDC and verify equal profile emails from distinct identities do not merge their accounts. Revoke an exchanged session through RSAuth.

### F-A10 A trusted web proxy can exchange its identity assertion for a session

**Supported.** Forward auth supports a web reverse proxy that already gates requests through a portal such as Authelia. The proxy strips client-supplied identity headers and sets the assertion from its trusted portal. `POST /auth/forward/session` reads the configured identity header, `Remote-User` by default, only from an allowlisted socket peer. The proxy allowlist is independent of trusted proxies for client IP limits. Missing peer information or absent, ambiguous, or malformed identity fails with `401`. The stable linkage is the configured provider name and asserted subject. RSAuth roles and session revocation apply after exchange. Portal sign-in, MFA, and recovery remain upstream.

**Acceptance.** Exchange a single valid proxy assertion, then reject an untrusted peer, absent peer information, and duplicated identity headers. Verify the resulting session can be revoked via RSAuth and that upstream groups do not set RSAuth roles.

### F-A11 A person signs in with a code or link sent to their email

**Supported.** The email method needs a mailer, trusted landing URL and server secret. Operators can keep one previous secret during rotation so challenges and known-device allowances can continue to verify. `POST /auth/email/start` returns the same `202` challenge shape for a well-formed eligible or ineligible address, subject to the public limits and proof checks. RSAuth handles address-dependent delivery after the response. Verify uses either the address, origin-bound code and matching request, or the link token. Both forms use the same challenge once and follow existing MFA and registration policy. Default lifetime is 15 minutes, with at most five wrong code attempts per challenge. The client clears the link fragment, retains the token in memory, and redeems it after the person confirms.

**Acceptance.** Compare start responses for eligible and unknown addresses with new enrollment off. Complete sign-in in a clean browser using a link, then reject reuse and an expired challenge. Complete a separate sign-in by typed code and obey the returned second-step requirement.

### F-A12 A signed-in account can verify, change, or remove its email address

**Supported.** `/auth/email/change` and `/confirm` prove control of the requested address as part of an authorized change. A password account confirms its password first. For other accounts RSAuth applies its configured recent-authentication policy, and it enforces applicable MFA. The verification step claims a unique address and reports `EMAIL_TAKEN` for a conflict. A change or removal ends other sessions and service credentials. An owner removal returns `422 LAST_SIGN_IN` when there is no other enabled sign-in method. An administrator can remove an address via the account update route, subject to the last-active-administrator safeguard, and that change ends the target’s existing sessions. A removed address cannot sign in or redeem old recovery proofs, and removal also invalidates open enrollments.

**Acceptance.** Attempt a stale or insufficiently assured address change, complete an authorized change, and check the old address and other sessions. Refuse to remove the address of an email-only account with no other eligible method.

## Recovery, Factors and Assurance

### F-A13 A verified email can recover a forgotten local password

**Supported.** With password, email, mailer, and a trusted recovery URL enabled, `/auth/password/forgot` returns a neutral `202`. An eligible account with a password and verified address receives a mail. Earlier mails stay usable until redemption, expiry, or invalidation. At `/auth/password/reset`, an expired, wrong or spent proof returns `401 INVALID_CODE`. Valid redemption returns a short-lived single-use enrollment, clears the password lockout, and ends sessions, access tokens, open MFA challenges, and standalone sign-in passkeys. The original password remains valid until `/auth/opaque/enroll/finish` consumes the enrollment and sets the new password. Finish revokes access again, issues no session, and leaves the remaining MFA policy in force. Recovery refuses `403 FORBIDDEN` if removing sign-in passkeys would erase every enrolled MFA factor. Recovery results report the effects and the possible need for existing data unlock material.

**Acceptance.** Compare eligible and unknown starts, redeem by code and by link on separate attempts, test expiry and replay, and interrupt enrollment before completion. Check old session revocation at redemption, old password rejection after finish, and a normal sign-in that still requests the existing second factor.

### F-A14 An administrator can invite or replace a local password by issuing enrollment

**Supported.** An administrator with the required assurance can invite a person into a new account without a credential, or issue fresh enrollment for an existing account, after the operator verifies the recovery request through its trusted process. The password reset removes the old password and enrollment immediately, clears the password lockout, and revokes sessions, service credentials, open MFA challenges, and standalone sign-in passkeys. Reset is refused if this would remove every enrolled MFA factor. The token is delivered securely and lets the person set their own password with OPAQUE. It is replaceable, single-use, and valid for 72 hours by default. Administrator unlock is also available to clear a password lockout without resetting the password.

**Acceptance.** Refuse enrollment to an unauthorized caller. Issue an enrollment and replace it before use. Check both the old password and the replaced enrollment fail, then set the password with the new enrollment and reject a replay.

### F-A15 People recover only through a remaining proof the deployment accepts

**Supported.** A lost password can use verified-email recovery or trusted administrator enrollment. A lost passkey or device can use a remaining passkey or another enabled sign-in method, including any MFA required for that method, then use security settings to remove and replace the key. A lost second factor can use another enrolled factor, an MFA recovery code after first-factor proof, or an enabled administrator reset. With multiple losses, each required step must be satisfied independently. With no valid proof or approved administrator or provider path, recovery ends without access. RSAuth has no public passkey replacement route. What the person says they lost helps the client choose a screen. Account access recovery leaves vault contents and unlock material in place, and a person who loses all device-only vault unlock material cannot regain that data through account recovery.

**Acceptance.** Verify a reported loss and an address alone grant no access. Try a password reset with no verified mailbox and a second-step challenge with no remaining proof. Verify another enrolled key permits recovery through normal sign-in.

### F-A16 Local sign-in supports TOTP and role-required MFA enrollment

**Supported.** MFA is off by default. Turning on `AUTH_MFA` requires a shared 32-byte key for protected factor storage and code verification. Password and email sign-in can return a single-use MFA challenge after the first step. Enrolled accounts can respond with configured factors, and a required role without a factor is offered enrollment before receiving its normal session. TOTP uses six digits and a default window of one 30-second step on either side. A successfully used step cannot be replayed. The default challenge lasts five minutes. The issuer defaults to RSAuth. Previous-key rotation is supported. Provider and forward sign-in use their upstream policies.

**Acceptance.** Enroll a required role at sign-in, sign in with an authenticator, then reject an expired challenge and a previously accepted TOTP step. Verify a deployment with MFA off has no MFA routes.

### F-A17 Security keys and standalone passkeys serve distinct sign-in roles

**Supported.** With WebAuthn support, an explicitly configured RP ID and allowed origins enable up to ten security keys or passkeys per account. Validate the ceremony type, challenge, configured origin and relying-party binding, require presence and the verification appropriate to the operation, and reject cross-origin frames. Check an assertion with the enrolled public key. Registration accepts ES256, Ed25519, RS256 with RSA keys of at least 2048 bits, and ML-DSA-44, -65 and -87. Accept none or packed attestation, including self-attestation or an attesting certificate's signature. The product does not enforce an authenticator model or a trusted attestation certificate chain. A key can answer the second step, provide a step-up, or serve as fresh proof for sensitive changes. First-factor enrollment and every standalone sign-in passkey need recent confirmation in the current session, by password or verified mail when there is no password. Existing factors can require step-up as well. With `passkey` enabled, an explicitly enrolled, discoverable, user-verifying passkey signs in without a username at `aal2`. The standalone ceremony is single-use and defaults to five minutes. Invalid standalone assertions return `401 PASSKEY_REJECTED`. A valid proof for a disabled account returns `403 FORBIDDEN`. Key listing, rename, and authorized removal are available. Factor and last-sign-in rules apply to removal. Stored keys still require MFA if WebAuthn is turned off, so the person needs another usable response or must wait for keys to be re-enabled.

**Acceptance.** Enroll a second-step key and a standalone passkey under the correct RP and origin. Verify each sign-in behavior, refuse a reused ceremony, and require recent proof to enroll a replacement. Attempt to remove the last sign-in method and check `LAST_SIGN_IN`.

### F-A18 Recovery codes and administrator MFA resets have separate authority

**Supported.** An authenticated person can generate ten one-time recovery codes, shown once, and remove them after step-up and fresh factor proof. A code can complete a local MFA challenge after first-factor proof while a primary factor exists. It cannot stand in for the first step. An administrator's separate MFA reset is off by default and requires the opt-in flag, the configured administrator assurance, and a target other than the administrator. It clears the target's authenticator, security keys, passkeys, recovery codes, and open challenges, revokes sessions and service credentials, and leaves the account subject to normal sign-in and enrollment policy.

**Acceptance.** Complete an MFA challenge with one recovery code and reject its reuse. Require fresh proof to generate new codes. Verify the default admin reset route is absent, then enable it, reject self-reset, and check that a reset invalidates the target's old sessions and factors.

### F-A19 Sensitive operations can ask for recent authentication or higher assurance

**Supported.** RSAuth exposes assurance and authentication method to the application. MFA verification or step-up with a current factor lifts the local session to `aal2`. The default recent-sign-in window is ten minutes. A protected operation can return `401 REAUTH_REQUIRED` for stale primary proof, `401 STEP_UP_REQUIRED` for missing or stale second-factor assurance, or `401 MFA_ENROLLMENT_REQUIRED` when a required role still owes enrollment. Administrator reads apply the assurance policy and accept an eligible `aal2` session of any age. Sensitive credential changes and administrator writes apply their recency and proof requirements.

**Acceptance.** Make an administrator read and change from a stale `aal2` session, observe the different outcomes, then step up and retry. Verify that a required but unenrolled role is directed to enrollment and that a step-up cannot authorize operations above the account's role.

## Sessions, Client Credentials and Abuse Protection

### F-A20 A person can sign out and revoke their own sessions

**Supported.** Sign-in methods that issue RSAuth sessions use revocable bearer tokens with a default sliding lifetime of 30 days and an absolute maximum of 90 days. The default session touch interval is one hour and can be set through the builder. The signed-in user can list their sessions, see the current one, revoke a particular session, or revoke all others. `POST /auth/logout` revokes the presented session, including for pending accounts. Credential resets and administrative access changes have stronger account-wide revocation where applicable. Ordinary logout and revoke-others leave service credentials valid. Microsoft direct access tokens have no RSAuth session lifecycle.

**Acceptance.** Sign in twice, list both sessions and find the current one, then revoke the other. Refuse revocation of another person's session. Log out of the current session and reject its next request while a separately issued service credential still works.

### F-A21 A native or command-line client can get a session through browser approval

**Supported.** An application can register one public device client and its application-owned verification page. The initiating client receives a device secret and a short user code, and polls on the server's interval. Its user verifies the trusted browser origin, signs in normally, and explicitly approves or refuses the full tagged code. Approval needs recent sign-in or step-up, plus any required MFA. The browser session must still be valid and eligible at exchange. A device-issued session cannot decide another request. The standard defaults are five minutes and a five-second polling interval. Early polls receive `slow_down`, adding five seconds to the interval. Expired, cancelled, denied, or stale approvals stop the exchange. A successful exchange returns a normal session once, without a refresh token or a vault key.

**Acceptance.** Complete browser approval and retrieve the session only from the initiating client. Exercise absent approval, early polling, explicit refusal and cancellation, and revocation of the approving session before exchange. Reject a second successful exchange.

### F-A22 Personal access tokens authenticate explicitly scoped service requests

**Supported.** `AUTH_ACCESS_TOKENS` is off by default. A recent signed-in session can issue a named expiring token with `read` and/or `write`, returned only at issue and identified by the `rsauth_pat_` prefix. The default maximum lifetime is 365 days, configurable up to 3,650 days. The owner can list and revoke tokens from a session. Scoped guards require the correct scope and session-only guards refuse service credentials. Each request uses the current account role and checks eligibility, expiry, and revocation. The application still authorizes access to its own resources. Password recovery, credential and administrative access changes can end tokens. Factor enrollment or removal ends them by default. An operator can configure an explicit keep/end choice for applicable changes, in which case omission returns `422 ACCESS_TOKEN_CHOICE_REQUIRED` without a change. Applications with their own long-lived credentials can apply `User::admits` with their credential's issuance time.

**Acceptance.** Exercise a read token, a write token, a browser session, and a disabled account on scoped and session-only routes. List tokens without secrets, revoke one, and verify both automatic revocation and the opt-in choice on factor changes.

### F-A23 A client can exchange recent interactive access for a self-revocable read credential

**Supported.** `AUTH_READ_CREDENTIALS` is independently opt-in. With a recent session and required MFA, `POST /auth/read-credentials` accepts exactly the `read` scope and returns a named, expiring credential once. It can survive sign-out of the issuing session. It can read through a suitably authorized scoped guard and fails write or session-only authorization. It shares account access cutoffs and the limit of 50 unexpired service credentials per account. The credential itself can revoke only its own bearer through `DELETE /auth/read-credentials/current`. When both features are enabled the owner can also manage it from the session token list. Disabling read credentials removes the routes and stops existing read credentials from authenticating.

**Acceptance.** Reject issuance with no recent session, insufficient MFA, or a write scope. After issuance log out of the temporary session, use the credential for a read, and revoke it without an ID. Reject subsequent use and a personal token's call to read-credential logout.

### F-A24 Public requests and proof attempts are throttled independently

**Supported.** The public-route default is 60 per client IP per minute. The separate client failure budget defaults to 30 per 15 minutes. Password sign-in has a per-account budget of five unproven attempts before an initial 15-minute lock, doubling up to 60 minutes by default. MFA has its own default five-failure budget and an initial 15-minute lock, doubling up to a day. These outcomes use `429` and `Retry-After`. A known password device has its own lockout budget and must still prove the password. RSAuth remembers the 20 most recently used password devices per account. After 100 consecutive wrong passwords, only a known device can try the existing password until the account resets its count through a successful allowed sign-in, password replacement, or unlock. By default no forwarded peer is trusted. The direct socket peer and configured trusted proxy hops determine client IP. Without peer information IP-based limiting cannot run. Email starts default to 30 per IP per hour and five per mailbox per hour, with separate allowances for a known device carrying a valid token for its matching address. Its default lifetime is 90 days and it establishes no sign-in proof. With email enabled, CAPTCHA defaults on for email sign-in and password recovery. The one-use solution generally lasts ten minutes and invalid proof yields `400 INVALID_CAPTCHA`. Authenticated email changes use their own checks and per-account mail quota.

**Acceptance.** Exhaust the password, MFA and client IP budgets separately. Verify proxy and direct-peer attribution. For email, reject a spent CAPTCHA solution, compare neutral responses for quota exhaustion at the mailbox level, and show that a known-device token for the wrong address gives no separate allowance.

## Encrypted vaults and application data

### F-V01 Encrypted storage starts with the first vault

**Supported.** After a full sign-in, the client creates an account data key, key vault, and sharing identity. The client encrypts data before upload. RSAuth stores wrapped keys and sharing state, and the application stores encrypted records and files. The vault is part of the default PostgreSQL setup. Axum mounts the vault under `/auth/vault`. Other servers can use `auth.vault()` and the same typed requests. The first vault conventionally has a server slot and **Enable End-to-End Encryption** is off. In that mode a full sign-in is enough to open the vault on a new device. The setting can be on for an individual account, or operators can require device-only first vaults with `AUTH_END_TO_END_BY_DEFAULT` and a client that declares `clients_show_recovery_key()` and displays the generated recovery key before saving. Existing vaults keep their setting. Verify both first-vault routes with a fresh account and confirm that the application stores an envelope in both cases.

### F-V02 A device recognizes whether it can safely use a vault

**Supported.** On every read, combine the header, all pages of retired-key links, any held key, and the device's prior `Memory` in `standing`. `Create` asks the client to create a vault, `AskServer` requests an open from the server, `Locked` asks for a slot, and `Ready` lets the app persist the new memory and send encrypted data. Keep memory by trusted server address and the username selected on that device. For unnamed provider or passkey sign-ins, use distinct locally named account entries. Once a device has observed a device-only vault, a missing vault, rollback, unproven replacement, or unexpected server offer blocks further writes. A recognized rotation can be followed through retained keys. A recognized start-over stops the old device and tells it to forget its key.

### F-V03 Passphrases and saved recovery keys unlock locally

**Supported.** A local passphrase slot derives its wrapping key using Argon2id, an NFC-normalized passphrase of at least 12 characters, and a per-slot random salt. The default is 64 MiB, 10 passes, and one lane. Readers admit 19–128 MiB, 1–16 passes, and 1–4 lanes, with at least two passes below 46 MiB. A separate generated recovery key can be saved offline and used directly on another signed-in device. In either case the client checks the slot and sealed header before using the opened key. Request schemas accept wrapped slots and proofs, so a client can leave both secrets out of requests. A device-only setup should have two independent ways to unlock. A password reset, MFA reset, or administrator intervention supplies no missing vault key.

### F-V04 WebAuthn PRF security keys can unlock a vault

**Supported.** A PRF-enabled passkey or security key can wrap a vault key. The slot records its relying party and credential identifiers. Creation requests user verification and checks a fresh assertion against the proposed slot before saving. The browser helper splits the credential and keeps the PRF result on the device, and RSAuth rejects a forwarded result. An application can combine a compatible MFA assertion and unlock on a browser using cached options, then check the freshly fetched header before using the key. Native clients use the platform PRF interface or, on Linux, the optional `vault-ctap` USB implementation off the UI thread. A vault slot can exist independently of sign-in enrollment. Verify that an unsupported PRF or the wrong credential leaves the user able to choose another slot.

### F-V05 Password sign-in can also unlock a vault

**Supported.** With OPAQUE password sign-in enabled, the client can add the sign-in password as a vault slot using the client-only export key and the supported HKDF-SHA256 wrapping format. A sign-in then opens a current slot without a second prompt. A vault must have another slot and permits only one password slot. After an ordinary password change or an OPAQUE rekey, rewrap the same slot ID with the new export key. Password reset by email, administrator enrollment, or an interrupted rewrap can leave that slot stale. A `stale` hint or `StalePassword` tells the client to offer another slot, then replace the old wrap after unlock. A password slot is refused when password sign-in is disabled.

### F-V06 A full sign-in opens a server-readable vault on a new device

**Supported.** The requesting device generates a temporary device key. `POST /auth/vault/open` seals the server's copy to it after full sign-in, and the device checks the returned key against the header and local memory. A pending account, a sign-in still owing MFA, or a personal access token cannot use this open. A device-only vault returns `VAULT_CLOSED`. A vault with an unusable server copy returns `SERVER_KEY_LOST`. The copy is protected using material derived from `AUTH_ENCRYPTION_KEY`, which operators back up separately. A device that still holds the current key can restore the missing server copy with proof. A lost copy can leave sign-in working while data remains inaccessible.

### F-V07 Browser and native clients share vault formats

**Supported.** The native `rsauth-vault` library accepts a source of secure randomness and performs no storage or network I/O. Native clients can use `vault-os` and keep key material in the platform secret store. The browser package builds the same Rust formats to WebAssembly and draws randomness from Web Crypto. Keep the format identifiers, base64url representation, and authenticated context unchanged when moving data between clients. Sealed records use the library’s versioned XChaCha20-Poly1305 format. Pin the WebAssembly and HTTP contracts to the RSAuth revision used by the app. Browser `kept` storage wraps the data key with a non-exportable Web Crypto key in IndexedDB and scopes it by server and account. A reload during the session can reopen without another prompt. Clear kept keys on logout or lost session, propagate forgetting across tabs, and report if local cleanup fails. Keep durable rollback memory separate from the session key. The key export/import form is available to trusted clients for purposes such as encrypted attachment metadata. Treat exported key text as a secret throughout its lifetime.

### F-V08 A second device can open a device-only vault by QR transfer

**Supported.** With the same trusted `AUTH_PUBLIC_URL` on both devices, two separate full sessions for the same account can transfer the current key. Both devices derive their account and origin from trusted local configuration and the authenticated account. The new device displays a short-lived QR offer. An existing unlocked device scans it locally, checks the commitment and approves with proof of possession after any required fresh MFA step-up. The vault must be device-only. The QR secret stays between devices. The HTTP relay delivers the sealed result once to the original requesting session. The receiving device verifies the returned secret, the current vault header and its remembered epoch before keeping the key. The receiver can poll every three seconds. The offer lasts four minutes, with up to a minute of clock tolerance and five approval attempts. There is one pending transfer per account. A competing session gets `VAULT_TRANSFER_PENDING` and `retryAfterSecs`, and ending either session withdraws the transfer. Device-client sessions and provider tokens without an RSAuth session cannot participate. Refresh both devices after a vault change. A saved recovery slot is the route when no unlocked device remains.

### F-V09 Slot changes require current possession

**Supported.** After first setup, the client uses its current vault key and the current header epoch to add, replace, or remove slots. The server enforces unique slot IDs within a vault, same-kind replacement, one passphrase, password, and server slot each, up to ten recovery slots and ten security key slots, and one slot per security key credential. Ordinary changes require applicable step-up. Removing a slot prevents new reads of that wrap from the server. A retained copy still opens the old key, so rotate when revoking a lost secret. A server slot stays in place during ordinary slot edits. Applications can report slot use through the slot-used route. On `VAULT_CONFLICT`, reread the header and rebuild. On `PROOF_INVALID`, unlock again. Attempting to remove the last slot returns `LAST_SLOT`. Verify that an authenticated client holding only a session cannot add its own slot to a device-only vault.

### F-V10 The encryption setting changes which devices and servers can open data

**Supported.** Enabling end-to-end encryption for a server-readable vault requires recent sign-in, applicable step-up, and a complete checked sharing round. Save the user's recovery material before submitting. The rotation installs new vault and sharing keys, removes the server copy in the same transaction, and rewraps private group slots. The device remembers the just-checked shared headers and treats their member keys as uncompared. Other devices unlock again and re-read sharing. Run group renewals and reseal existing records to finish the transition. A server that held the old keys may retain old data or open older copies. Disabling end-to-end encryption uses current key possession to add a server copy and keeps the existing data key. A refused enable-server request may already have disclosed that copy, which requires a rotation to replace.

### F-V11 Key rotation keeps old records available during migration

**Supported.** Rotation generates a new data key and full slot set, wraps the old key for migration, and updates the vault, sharing key wrap, and all private group slots together. Rotation requires applicable step-up. While a server slot exists, server policy also requires a sign-in within `AUTH_RECENT_SIGNIN_MINUTES`. On `REAUTH_REQUIRED`, complete recent sign-in and retry. On `STEP_UP_REQUIRED`, satisfy the account’s MFA policy first. Refetch vault and sharing state and replan on `VAULT_CONFLICT` or `SHARING_CONFLICT`. Apply the ring's pending chores before writing to private groups that need renewal. Read all retired-key pages and follow the retained chain to reseal old records. The app can stop and resume this migration on another device. It uses current keys for new edits while it completes the historical work.

### F-V12 Starting over creates a new vault generation

**Supported.** When every slot is lost, the client can show the current key ID and offer an explicit irreversible start-over. Submit that ID only after recent sign-in and applicable MFA step-up. RSAuth deletes the old vault, identity, and the account's group positions, and removes groups nobody else can access. Application records linked with an appropriate cascade can go with the vault. A dependent reference without that cascade can refuse the operation with `409 VAULT_IN_USE`. For files and other external content, page over `VaultService::started_over` using the timestamp and account ID and clean up content from before the reset. Creating the next vault requires recent sign-in and applicable step-up. It begins at a higher epoch. An older unlocked device detects `StartedOver` and stops using the old key. This restores an empty account vault. Start-over cannot recover records whose only unlock material was lost. Remaining authorized recipients can still open the groups they retain.

### F-V13 Server-readable keys can be opened for authorized application jobs

**Supported.** The application authorizes the job, supplies a fixed audit reason, and keeps the account key inside the `open_for` or `open_for_job` callback. The job capability belongs to an active approved account, the RSAuth instance that issued it, and its current server-readable vault. After rotation, closure, or loss of access, reacquire current state or skip the account. Inside a caller-owned PostgreSQL transaction, `check_job_on` checks and locks current account and vault state until commit. It gives current key status and eligible retired envelopes, newest first, excluding keys from before start-over. Use `READ COMMITTED`, do expensive work before taking the lock, and write application rows after authorization and key checks.

### F-V14 Records are encrypted and bound to their application context

**Supported.** `Keys::seal_value` produces a JSON envelope padded in 256-byte steps with `kid` and `sealed`. Use a stable application namespace, record kind, and record ID for both sealing and opening. Use raw-byte methods for formats that define their own serialization and padding. Copying an envelope to another record fails context verification. A different key yields `OtherKey`, changed ciphertext or context yields `Damaged`, and an unsupported format identifier yields `UnknownAlgorithm`. Server admission distinguishes a missing vault, plaintext, and a replaced key with `ENCRYPTION_NOT_SET_UP`, `ENCRYPTION_REQUIRED`, and `ENCRYPTION_KEY_REPLACED`. Admission checks the envelope shape and current key ID. The client authenticates and opens the encrypted value, and the application still enforces its own record permissions.

### F-V15 Encrypted attachments stream independently of record keys

**Supported.** Give each file a fresh key and stable file ID. Store the key, filename, and size in encrypted attachment metadata. The file format binds the application's context, file ID, chunk order, and lengths. Chunks are 64 KiB except the final chunk, which can be shorter. The client can read the whole file incrementally or authenticate a selected chunk using the header and sealed size. Commit the attachment record after the blob upload succeeds. Clean up orphaned uploads and expose missing blobs as an application error. A vault rotation or move between collections can reseal the attachment metadata while leaving the file bytes intact. A replacement file gets its own key and ID.

## Encrypted sharing

### F-V16 Sharing identities support comparison and key-change handling

**Supported.** The client seals a sharing identity under its vault key. The public-key lookup takes 1–100 account IDs, deduplicates them, and omits missing or inactive accounts. For device-only sharing, the app can show comparison codes and record verified keys in account-wide sealed `Trust`. A replaced key gives a notice and can continue under the default setting. With **Stop Sharing When a Key Changes** enabled, the ring holds affected sharing writes and renewals until the current key is compared and the affected grants renewed. A server-readable device trusts current server-reported keys and keeps no durable group-header trust. Sealing to a recipient public key addresses that recipient. The sharing header signature supplies signer authentication for grants. Sharing metadata remains visible to the server, and the server can open shared content if it can open any account with accepted access. A new member can read historical records when retained keys and old ciphertext are both available.

### F-V17 Collections keep independent keys across nested placement

**Supported.** Create an application collection and an RSAuth group with the same stable ID. A standalone group starts private and every collection has its own key. The first share grants the existing key. Three levels of nesting are supported, such as goal, project, and task. Each parent slot passes eligible accepted access down to its children. A direct task grant opens the task and accessible descendants while leaving parent and grandparent collections closed to that recipient. A move must be authorized at both places and preserves direct grants while replacing the inherited audience. A shared group can remain independently shared when placed inside a private app container. Accepted root managers govern shared nested groups. A signed change removing access renews affected keys and wraps predecessors for remaining readers. Upgrade all clients reading a tree before enabling third-level writes for that tree. Limits are 100 members in one group, 1,000 descendants under a root, 3,000 listed places per shared tree, and 2,000 changes and deletions combined in a batch. Inherited managers count in every group that lists them. An account can hold up to 20,000 owned private groups and separately up to 20,000 groups it manages through accepted memberships. The application owns placement, collection rows, ID reuse policy, and permissions beyond the group grant.

### F-V18 Invitations, accepted access, and departures are distinct

**Supported.** Invite people to an individual group, then have the client check that it can open the grant before accepting. An invitation carries no accepted membership of its own. Accepted direct membership can coexist with inherited membership. Declining direct invitations, including declining all, leaves independently accepted access intact. Use the leave action to decline an invitation or depart from an accepted place. The rejoin action makes the person eligible for a later invitation. A sole accepted manager of a standalone group cannot leave it without arranging management or stopping sharing. Handle `LAST_MANAGER`, `LEFT_GROUP`, or `SHARING_CONFLICT` by explaining the current state and reloading before another attempt. Limits are 100 pending invitations per inviter for a recipient and 1,000 total for the recipient. After a former member loses their last accepted place, the application stops serving records to them. A voluntary departure alone does not rotate the key. A manager or authorized renewal job must renew before the former key ceases to be current. Copies they previously received stay with them.

### F-V19 Application records and sharing changes can commit together

**Supported.** Clients plan signed group changes with `KeyRing::plan` and submit a batch based on current headers and application placement. All accepted changes in the batch share one position. With PostgreSQL, use the application’s `READ COMMITTED` transaction and call `sharing_on`. Save sharing changes before locking or updating application rows. For record writes, lock the group rows before reading accepted memberships and current key state. Enforce application business roles and envelope key IDs in the same transaction. For application-owned collections, block the generic `POST /auth/sharing/changes` route and use an app route that saves group and collection rows together. Read and verify the current state after a conflict or lost response, and apply the receipt to the local ring after commit. The application rolls back its whole transaction on a failed group change or record write.

### F-V20 Authorized server jobs can share and renew server-readable groups

**Supported.** A job can obtain `JobSharing` from an account-bound open capability, open the sealed identity with server access, read public keys and groups, and submit a signed group plan. The caller can commit it inside its application transaction. RSAuth rechecks active account status, the current server-readable vault, and appropriate management at save time. Jobs cannot accept or decline invitations, leave groups, or replace the vault or account identity. When combining a sharing change and a job vault lock in one transaction, perform the sharing change first and application writes last. With PostgreSQL and `vault-os`, an operator-scheduled caller can invoke `renew_shared_groups` to process due shared groups using a qualified accepted manager whose vault the server can open. It can try another eligible manager, retries are bounded, and it returns saved batch and failure counts. The scan starts from zero for a new instance. A failed eligible account is retried on the next two calls before being left until its groups change again. Private groups and groups without such a manager still require action by an authorized client.

### F-V21 Trusted group reads preserve checked history and record boundaries

**Supported.** Finish every page of `GET /auth/sharing/groups` using the checked position, history, and `after` and `afterGroup` cursors where returned. Validate signed headers, manager authority, consecutive epochs, linked header digests, and parent access. Read waiting groups separately with `from`, parents first, to fill missing history. Follow `rest` pages using `from` and `past`, and drop a group if its individual read returns 404. They can keep older readable keys while holding back writes. Reload a changed trust revision and unlock again if the account key changes. Save the account-sealed key ring and app cursor safely, preferably with the records. Use `writing` for current edits. Around a completed record read, use `before_records` and `after_records` to mark only groups completely read. Thereafter `admit` refuses newly supplied records under keys older than that mark. Previously verified local records remain readable. An intentional historic read uses retained keys and explicit app verification, and a fresh ring has no prior local record mark.

### F-V22 A retained native snapshot can repair a record cache

**Supported.** Before advancing record admission marks, build a `record_snapshot` for an account, group, app feed history, and verified completed boundary, using the exact live inventory. Prior-key entries need exact evidence from the previous trusted snapshot. Persist the sealed ring, snapshot, records, and verified boundary together and keep account-key storage separate. To repair, first complete normal sharing sync, then keep entries that match and fetch missing entries for the same boundary. Verify each entry's group, ID, kind, version, and envelope through `RecordRepair`, then decode it with the app's normal checks. Replace the cache only after the verifier confirms the complete set. Wrong ciphertext, lost current access, or an incomplete inventory leaves the last verified cache intact.

### F-V23 An approved portable checkpoint can initialize a native device

**Supported.** An authorized app publisher with a checked ring and current trust can seal a complete record checkpoint under the current group key. Alongside the app feed's blob, deliver the intended group, feed history, verified boundary, and exact blob fingerprint through an independently authenticated approval channel. On the new device, resolve any pending direct invitation and finish sharing sync. Opening checks the blob, matching scope, checked sharing history and position, and current accepted access. Apply the same exact-inventory repair and commit only the full verified set. Deletions are represented by absence from that complete set. Keep the prior state on incomplete or failed validation. For later catch-up, check current-key admission on new or changed records and obtain another approved checkpoint if a needed change is already historical. Checkpoints require app-owned feed and approval integration and use the native Rust API. For each feed history, a trusted publisher can initialize from a verified complete snapshot. Without prior evidence for older-key contents, initialize from a verified current-key inventory.

### F-V24 Restored sharing state triggers an explicit resync

**Supported.** Before serving a restored PostgreSQL backup, operators run `end_restored_access` and app restore cleanup in one transaction. This invalidates prior access and changes the shared history. A device encountering another history or a server position behind its checked position gets `Restored`. Server-readable clients discard their ring and re-read. Devices that remember a device-only account ask the user to confirm the restore before clearing vault memory and kept keys, reopening the vault, accepting restored trust, and reading the groups from the beginning. Display memberships that may have reappeared. Keep the local verified state until confirmation, and decline to let an older app feed boundary silently replace a newer verified boundary.

### F-V25 A device verifies a checkpoint publisher's signed approval

**Supported.** For end-to-end shared groups, an accepted current manager whose signing identity matches the checked group and its governing ancestry can call `RecordSnapshot::approve_checkpoint`. The app may further restrict who can publish. The operation returns an encrypted checkpoint and a signed approval. The approval binds the publisher, sharing history and position, group and governing header digests, app feed history, exact boundary and checkpoint fingerprint. Store both through app-owned storage. The feed is an immutable inventory at the approved boundary.

The recipient finishes sharing sync and calls `KeyRing::open_approved_record_checkpoint` with its current ring and trust, expected scope, approval and encrypted checkpoint. Verify the publisher against the current checked authority before opening the checkpoint. Reject an older local ring when saved trust already remembers later sharing state. A changed group or governing header needs a new approval. Removal, departure or replacement of a publisher's key invalidates their previous approval once that state is known. App sync supplies the independently expected boundary and must refuse rollback. Complete record repair and decoding are still required before saving the inventory or moving its verified cursor.

A direct-only recipient of a nested group may have the child key without enough evidence to check the governing ancestry. It cannot use this approval path until it has that proof. Server-readable mode has a different trust model and does not use this approval. Independently authenticated checkpoint fingerprints remain an alternative where the application provides that channel.

## Vault and Sharing Acceptance Examples

| Feature | Example and expected result |
| --- | --- |
| F-V01 | A new approved account creates its first vault on the device. Concurrent creation preserves one vault. With end-to-end onboarding configured, the result has no server slot. |
| F-V02 | A freshly fetched matching header can use retained local key material. A device that remembers device-only access puts an older epoch or unproven replacement into review and preserves its memory. |
| F-V03 | Unlock with a valid recovery key and then with a passphrase. A typo or incorrect secret opens nothing. Removing one slot leaves the other usable. |
| F-V04 | Use a PRF-capable key under the configured relying party. Cancellation, an unrelated credential or a key without PRF leaves the existing vault intact. |
| F-V05 | A password sign-in can open its matching slot. After recovery the new export key cannot open the stale wrap. Use a surviving independent slot to regain access and replace the password wrap. |
| F-V06 | A new fully signed-in device opens a server-readable vault. A pending account or scoped token cannot obtain the sealed key. |
| F-V07 | Seal a record in the browser and open it in a native client at the same record identity. Signing out removes the browser's kept session key. |
| F-V08 | Approve a local scan from a second full session. That requesting session retrieves the sealed answer once. A copied request ID alone never opens the vault. |
| F-V09 | Add an authorized slot under the current epoch, then reject a competing edit against the stale epoch. Removal of the last slot fails. |
| F-V10 | After committing a switch to device-only access, a server job can no longer open the current key. A previously approved copy of an old record remains a separate exposure. |
| F-V11 | Rotate and write a new record under the new key. A second device can finish migrating earlier records using retained keys without resealing the new one. |
| F-V12 | Start over with current authorization. An old device detects the restart, and a required dependent app reference prevents discarding the old vault until the reference is resolved. |
| F-V13 | A checked server job can use the current vault in a transaction. Closure that commits before job validation refuses the stale capability. A closure that arrives after the job takes the lock waits for the transaction to end. |
| F-V14 | Swapping envelopes between record IDs or types fails normal decoding. A correct envelope returns the same value and verifies padding. |
| F-V15 | Download an encrypted attachment and authenticate each chunk, including completion. Missing or reordered chunks leave no verified complete file. |
| F-V16 | Compare the expected identity and then use the group. A changed key that waits for comparison can suspend outgoing sharing. |
| F-V17 | Share a task directly under a project in a goal. The recipient opens the task and gains no ancestor access from that grant. A valid move preserves direct membership. |
| F-V18 | Decline a direct invitation while holding accepted parent access. The parent route remains effective. Departing all routes ends served access and requires renewal to move off the earlier key. |
| F-V19 | Fail the app record write after a valid group change in the same transaction. Caller rollback leaves sharing and records unchanged. |
| F-V20 | Renew an eligible server-readable group. A device-only account stays unavailable to the job, and an unreadable group does not prevent other eligible work. |
| F-V21 | Begin a later group read from a remembered cursor. A partial page round does not complete the read or advance a record mark. An unexpected history prompts review. |
| F-V22 | Clear one cached row while retaining the verified local snapshot. An exact repair completes it. A changed row or missing page leaves the last verified boundary untouched. |
| F-V23 | Start a clean device after rotation with independently approved evidence. It reads the exact historical inventory. A same-ID changed envelope or incomplete inventory remains uncommitted. |
| F-V24 | Restore an older database and see a new sharing history. Ask the device-only user before resetting the read state and reloading groups. Keep the earlier app copy if the group cannot be verified. |
| F-V25 | A fresh authorized recipient verifies a current manager’s approval after rotation and repairs the exact historical records. A changed boundary, fingerprint, older header or missing ancestor proof leaves its trusted state unchanged. |

## Approved Work Remaining

### F-R01 Recover an Unverifiable Group Into the Same Collection

**Required.** After an installation restore, an owner with a device's earlier copy must be able to recover it into the same logical goal or project when the group presently cannot be verified. Require independently verifiable current owner authorization, verify the ancestry, and present the exact direct and inherited audience for explicit review. Use a fresh group key. An excluded account must lose every route to that key. Keep a descendant's independently granted access unless the approved action changes it. Refuse if any required access, ownership or hierarchy proof is unavailable.

Recheck the reviewed state under locks and apply the provider change and the recovered encrypted app rows inside one caller-owned PostgreSQL transaction. A concurrent audience or hierarchy change, invalid proof or failed application write leaves sharing and records unchanged. A lost response must permit the app to determine the commit or retry safely. Other devices require an authenticated transition that preserves previously established rollback protection. Current restore invalidation, ordinary verified group changes and approved inventory checkpoints are separate supported operations. They do not authorize recovery of an unverifiable group.

**Acceptance examples.** A verified owner selects a fresh audience and an accepted new recipient opens the recovered rows. A removed prior member with no remaining route cannot open the new key. A changed audience or app write error leaves both old state and records intact. An existing device can distinguish the approved transition from an earlier or unauthenticated header.

### F-R02 Authenticate a Checkpoint Publisher From Checked Sharing State

**Required.** A newly authorized device must be able to verify an authorized publisher's approval from app-owned storage using checked sharing state. Bind publisher and authority, the RSAuth sharing history, group, app feed history, exact boundary and fingerprint of the encrypted checkpoint. Fresh sign-in and accepting a supported share should suffice for the checkpoint flow after the ordinary sharing verification. The app chooses the expected immutable feed and boundary and refuses rollback. The existing checkpoint verifier still checks the exact encrypted inventory and completeness. A recipient fails closed if approval is absent, outside its group or feed, from an unauthorized or stale publisher, or if the inventory cannot be verified. An approval does not imply authority to alter a different group or delete app records beyond the complete verified scope.

F-V25 implements signed approval for end-to-end recipients with checked governing ancestry. The remaining case is a direct-only nested recipient whose ordinary sharing view does not include the authority needed to verify the publisher. Provide that proof without granting ancestor record or decryption access.

**Acceptance examples.** A currently authorized device can verify a genuine approval and read unchanged historical records without an additional fingerprint exchange. A modified approval or an approval outside the publisher's current authority is refused. A partial response leaves the verified position unchanged.

### F-R03 Support Native Windows Vault Authenticators

**Required.** Add a native Windows path through the platform WebAuthn interface for hardware keys and Windows Hello where PRF is supported. It must enroll and unlock the same vault slots as a compatible browser on the same relying-party ID. Preserve user verification, chosen credential, cancellation and explicit no-PRF handling. Requires a Windows version with working PRF support and real hardware verification. Windows browser WebAuthn does not stand in for this native adapter.

**Acceptance examples.** A compatible native Windows client creates a slot that can be unlocked in the browser on the same RP ID, and vice versa. Cancelling or using an authenticator without PRF leaves the vault unchanged.

### F-R04 Expand Verified Vault Authenticator Compatibility

**Required.** Run a real-device compatibility matrix for the supported browser and native vault-slot paths. Exercise two physical keys, a platform passkey, cross-client slot use, removal of one key, absent PRF, cancellation, account permissions to open the device and protocol limitations. Record the actual OS, browser and key versions validated. Software-key and virtual-browser checks do not verify all physical transport or provider combinations.

**Acceptance examples.** A report distinguishes verified devices and unsupported devices, including both directions of browser/native slot interoperability where claimed. Any missing hardware or untested version is identified.

### F-R05 Offer an Additional Authenticator Algorithm

**Required.** Add optional SHA-256 TOTP only with verified app compatibility and first-code confirmation. Preserve existing SHA-1 enrollments. Record the selected algorithm per factor so it remains explicit throughout that factor's life. The current default for future enrollment remains a decision. Revisit by 2029 at the latest.

**Acceptance examples.** An app that ignores the advertised algorithm does not silently enroll an unusable factor. Existing SHA-1 credentials continue to work.

### F-R06 Adopt a Supported Hybrid Password Suite When Available

**Required.** Preserve the existing password suite while adding a vetted hybrid password exchange once an appropriate standard and maintained, audited browser-compatible implementation are available. Identify suites explicitly, preserve the no-plaintext-password property, and migrate interoperably when a user next signs in with their password. An already protected vault password slot must follow the changed export key without losing data. Revisit the standards and implementation availability before 2030. The exact replacement suite and default remain undecided.

**Acceptance examples.** A legacy account signs in during transition and retains its password-based vault access. No automatic migration can strand an account when the client cannot finish the new enrollment.

### F-R07 Require Hybrid Provider TLS by Default After Interoperability

**Required.** The current explicit hybrid-only option stays available. Make the stronger mode the default once supported identity providers and intermediaries can negotiate it. Retain the allowed fallback while policy permits it, and keep an explicit setting for deployments that still depend on it. Recheck provider readiness before changing the default.

**Acceptance examples.** A deployment needing the strict mode rejects a provider without the required negotiation. A default change is verified with Microsoft and commonly supported OpenID Connect deployments before it is offered to existing installations.

### F-R08 Apply the Compatibility Promise From Version 1.0

**Required.** Compiled feature, Rust facade, database and HTTP upgrade contracts must preserve an installed client through compatible releases within the same major version. Releases include migration and upgrade instructions. Owners can stop, back up, upgrade and restart with a short outage. A new major version supplies a lasting manual migration guide or porting tool. The pre-1.0 build does not confer that compatibility guarantee.

**Acceptance examples.** A supported client pinned within one major version continues to operate against the compatible newer server. A major upgrade has a documented way to carry installed data and application use forward.

## Open Questions and Verification Gaps

| ID | Area | Decision or missing evidence |
| --- | --- | --- |
| O-01 | F-R01 | Choose the independent source of current shared ownership and transition authorization after restore. A historic manager, a restored owner row and a group key do not each establish current app ownership. Define how the same collection ID, new sharing generation, reviewed descendants and a retry receipt are independently verified. |
| O-02 | F-R02 | Signed approvals require the checked governing ancestry. Define how a direct-only nested recipient can check its current publisher authority without receiving access to the ancestor data or keys. App authorization and freshness policy still apply even when a signature is valid. |
| O-03 | F-R03, F-R04 | Physical and provider platform claims require the hardware matrix. Current browser and software-key tests do not establish every documented hardware/browser combination. |
| O-04 | F-R05–F-R07 | Choose a future TOTP default after client compatibility checks, a password suite after standards and library availability, and the TLS cutover after provider support. |
| O-05 | Future scope | Fine-grained product permissions, simultaneous multiple OpenID Connect issuers, and tokens for independent services are design directions. Their required behavior and delivery conditions are undecided. Product-specific encryption adoption and client UX stay with each application. |
| O-06 | Installation acceptance | Rehearse an actual restart from separately backed-up secrets and database on each supported deployment. The library provides the restore operations. Possession of those backups and a live exercise are operator evidence. |
| O-07 | External integrations | Product acceptance with a live Authelia deployment and complete end-user workflows is app-owned. Library protocol tests and example integration are evidence at their own boundary. |
