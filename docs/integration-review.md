# Integration Review

RSAuth being safe does not make an application that uses it safe. This is the check of the part in between: what an application does with RSAuth's sessions, tokens, roles, and settings. Run it before the first release of an application, when it changes its sign-in, adds a kind of credential, a stream, or a background job, and when it moves to a newer RSAuth.

It has two parts. The script finds what a search can prove: it reads SQL one line at a time, so SQL over several lines or built at run time is left to the list. The list is read against the code by a person or an assistant. The [integration guide](./integration.md) explains how to build each part, and its [checklist](./integration.md#checklist) covers the first adoption.

## Run the Script

From a checkout of RSAuth, with the path to the application's checkout:

```bash
bash scripts/check-integration.sh ../my-app
```

It needs `cargo` and `node`. It reads tracked files, changes nothing, and runs none of the application's code. `FAIL` is a mistake, and the script then exits with 1. `REVIEW` names the files to read for a question in the list below. A clean run says nothing about those questions.

| The script fails when | Because |
| --- | --- |
| `rsauth` has no `rev` or `tag`, or one this checkout does not know | Nobody can tell which security fixes the application has |
| An inner crate is a dependency | Only the facade keeps its contract |
| The `testing` feature is on outside `dev-dependencies`, also through a default feature of the application | Its fakes accept made-up credentials |
| SQL uses more of `auth` than the [database contract](./adr/025-what-applications-may-rely-on.md) | It goes around RSAuth's checks and breaks on an upgrade |
| Nothing calls `purge` | Ended sessions and old records stay in the database |
| Nothing passes the peer address on | The limits per address do not work |
| A tracked sample file has a value for a secret that the server's code does not name | A deployment made from the sample runs with a public secret |

## Read the Code

Answer each question with a place in the code or a test. "The client does not do that" is no answer: assume a client that sends whatever it likes.

### Settings

- [ ] The server refuses every secret of its sample files outside local development: `AUTH_SETUP_TOKEN`, `AUTH_ENCRYPTION_KEY` and its `_PREVIOUS`, `AUTH_OPAQUE_KEY` and its `_PREVIOUS`, `AUTH_EMAIL_SECRET`, and `AUTH_MFA_KEY`. RSAuth cannot know that a value is public. With a known setup token, a stranger becomes the first administrator.
- [ ] `AUTH_SMTP_LOG`, `AUTH_SMTP_ALLOW_PLAIN`, and any switch that turns sign-in off work only in local development.
- [ ] `AUTH_TRUSTED_PROXIES` names the proxy and nothing wider, and the server's own port is not reachable around it.
- [ ] Secrets and content the server has to read are sealed with `rsauth::sealer` under the application's own name, bound to their row, and never with a cipher of the application's own. Lookups of typed codes use `Sealer::hashes`.
- [ ] An application that depends on a setting, such as `AUTH_MFA` for second factors, refuses to start without it.
- [ ] The pool that serves requests has an acquire timeout of at most 5 seconds and a `statement_timeout` shorter than the deadline of a request.

### A Second, Dishonest Server

For a client that can connect to more than one server. Run the client against a server of your own that passes every request on to the real one, and sign in with each method: the real server must refuse.

- [ ] The client binds each sign-in (`bindToServer`) to the address it sends to, from its own configuration, never from an answer of a server ([The Server's Address](./integration.md#the-servers-address)).
- [ ] `AUTH_PUBLIC_URL` is set to that address, not filled from `Host` or another request header.
- [ ] Every screen that takes a mailed code (sign-in, address change, password recovery) sends what `codeForServer` (`rsauth::code_for_server`) returns, and nothing when it returns nothing.
- [ ] With `microsoft`: the client gets a token only for the API it was configured for, never one a server names.

### Every Request

- [ ] The guard is in front of every route, also unknown paths, other methods, exports, files, and tool servers. Each route without it has a written reason, and a test walks the OpenAPI document and expects `401` from the rest.
- [ ] A request held open cannot act after its access ended: routes behind `.stream()`, routes without axum, and handlers that wait before they write check the token again ([requests held open](./integration.md#requests-held-open)). The server gives each request a deadline.
- [ ] The caller comes from RSAuth on each request. No role, account id, or pending state is taken from the request or kept from an earlier one.
- [ ] Code that calls `identify` in place of `verify` refuses `pending` accounts itself.
- [ ] Each role maps to the application's own levels by name. A role RSAuth adds later gets the least access.
- [ ] Each query is limited to the caller's own data, or checks the membership that allows more. A test tries the record of another account.

### Personal Access Tokens

- [ ] The scope follows what a request does. Tools that take reads and writes by the same method check the scope in each tool.
- [ ] Routes for administration, devices, encryption, and other credentials take sessions only (`Principal::require_sign_in`, or a guard without a scope).
- [ ] A token cannot make anything that gives access for longer than the token itself, such as an application password or a new key.
- [ ] A [read-credential client](./integration.md#read-credentials) ends its temporary sign-in session and revokes its read credential on logout.

### Credentials of the Application

Tickets in addresses, passwords for other programs, device keys, editor grants, and push registrations are credentials too, and RSAuth does not know them.

- [ ] A ticket or grant made in a session ends with that session. Keep or seal the token it was made with, and call `verify` again on each use. A signed account id with an end date outlives signing out, a revoked session, and a new password.
- [ ] One that is meant to last is random, stored hashed or sealed, limited to one purpose, shown in a list, and can be removed. Its use checks `User::admits(created_at)`, which refuses disabled and pending accounts and what was made before a password change or recovery.
- [ ] What belongs to one session, such as a push registration, references `auth.sessions (id)` with `ON DELETE CASCADE`.
- [ ] Recovery actions follow the deployment capabilities from `GET /auth/setup` and the [account recovery contract](./account-recovery.md). Before verification, the client displays the same recovery response for eligible and unknown addresses. It uses the mounted RSAuth routes for all proof checks and transitions.
- [ ] With email sign-in, every web screen that asks for a mail shows the captcha while `GET /auth/setup` answers `emailCaptcha: true`, with the widget bundled in the application, and sends the `request` of the answer with the code. The application asks for a device token after sign-in and sends it with later requests.
- [ ] If recovery or enrollment returns `FORBIDDEN`, the client offers only available sign-in options or configured administrator help and explains when recovery is unavailable.
- [ ] After a password change and a reset, the screens show `signInEmail`, `passkeysEnded`, and `contentNeedsKey` from the provider responses. They offer to remove an address belonging to someone else through `DELETE /auth/email` for a signed-in owner or `removeEmail` in `PATCH /admin/users/{id}` for an administrator.
- [ ] The documentation names any that still works after a password recovery, such as a public link, and where a person removes it after a break-in.

### What Goes On Without a Request

- [ ] Each live stream and socket checks its session and role again while it is open, at least every few seconds or before each event, and ends when that fails. The guard ran only once, when it opened.
- [ ] Background jobs, reminders, and push messages skip accounts that are not active.
- [ ] A server between a person and the application, such as a tool server with its own sign-in, holds a session of that person and ends its own tokens when the session ends.

### Finding Other Accounts

- [ ] A route that calls `find_user` first checks that the caller may invite, then counts the lookup against a limit for each caller. The answer tells whether an account exists.
- [ ] Lists and errors show no accounts that the caller has no relation to.

### Encrypted Accounts

- [ ] Every write calls `rsauth::admit` in the same step that stores the record, also imports, tools, and jobs.
- [ ] Account-scoped records reference `auth.vaults (user_id)` with `ON DELETE CASCADE`, so that they go when the person starts over. Content kept elsewhere, such as files, is deleted from `VaultService::started_over`.
- [ ] Every new secret, such as a recovery key or a passphrase, is stored by the person before the request that replaces their slots is sent.
- [ ] Each file has an independent random key stored only inside its sealed attachment record.
- [ ] Clients make the vault and the sharing key at the first sign-in without a question. While the server can open the account, nothing asks or warns: no passphrase, recovery key, code comparison, or rollback dialog.
- [ ] Every read of the vault asks `standing`, with the device's `Memory` from `Memory::place(server, typed username)`, never from anything the server answers. A sign-in that types no name uses the method for the first account and a name picked on the device for each further one, so two accounts never share a memory. The memory survives a sign-out, and only the person can make the device forget it.
- [ ] A web client calls `forgetKept(server, account)` of `@rsauth/vault/kept` at sign-out, at every `401` that ends the session, and at a start without a session for that account, and drops the key from memory in the `onEnd` of `keepUnlocked`. It keeps the key nowhere else, such as `localStorage`, and sends a strict Content Security Policy.
- [ ] The server opens an account through `VaultService::open_for` or `VaultService::open_for_job`, with a fixed reason that holds no content, and keeps no copy of the key. An account that only its devices open is left out of server jobs.
- [ ] Sharing jobs check application authorization and user confirmation, use the borrowed `for_job` view, and save sharing changes and application rows through one caller-owned transaction.
- [ ] Turning on end-to-end encryption renews every group the account manages and encrypts every record again; the settings page says so until it is done, and says that the switch protects what is written from then on.
- [ ] `AUTH_ENCRYPTION_KEY` is backed up apart from the database: losing it loses the accounts that only the server opens.
- [ ] No feature quietly stores or logs the plaintext of an encrypted account, such as search, previews, notifications, and exports.

### Encrypted Collections

- [ ] Every collection has a group from creation, including private collections. First share keeps the existing key and records. A collection created inside a shared parent inherits its audience.
- [ ] Every record write locks the group and reads `memberships` in the same transaction. The server refuses an envelope whose key ID differs from the current group key.
- [ ] Everybody who can read the group receives every record encrypted under that group's key.
- [ ] Groups are created only through the application's own route. It refuses a new group whose id already has a collection row, and `POST /auth/sharing/changes` is blocked. Denied case to test: a new group with the id of an existing row.
- [ ] Application rows and sharing changes commit in one transaction. Run RSAuth before application writes. Keep the writes short: other group changes wait for the commit.
- [ ] Store the ring and record position together with the records. If the writes are separate, commit the records and their position first.
- [ ] Read group changes and capture the record snapshot before asking for the latest record position.
- [ ] Fresh devices authenticate the checkpoint fingerprint and feed boundary independently of the record response. Missing or invalid evidence leaves the scoped data and verified position untouched. [Checkpoint integration](./integration.md#bootstrap-a-device-from-an-approved-checkpoint)
- [ ] Signed approvals use the current checked group and governing ancestry, and the application rejects earlier boundaries. A recipient that cannot verify the authority keeps its previous state. [Checkpoint publisher verification](./integration.md#verify-a-checkpoint-publisher-from-checked-sharing-state)
- [ ] Use `admit` for every record newer than the device's copy. Use `HeldGroup::key` for records already on the device and for a complete reread.
- [ ] For partial cache repair, keep the sealed snapshot and its trusted boundary on the device. Match every recovered record against that snapshot and finish only after all missing records verify and decode. Use restore review if the snapshot is unavailable or the history changed. [Repair a Device's Record Cache](./integration.md#repair-a-devices-record-cache)
- [ ] Removing access proceeds even when another person's key changed. Leave that person out too, then bring them back after their new key is accepted.
- [ ] Offer **Accept** only for an invitation the key ring opened.
- [ ] Show groups that fail to open and disable writes to them.
- [ ] Only managers of both places approve a collection move.

### Web and Native Clients

- [ ] Links for enrollment, recovery, and sign-in carry the token in the fragment. The page removes it from the address before it does anything else.
- [ ] OpenID Connect sign-in checks `state` and `iss`, sends the nonce, and uses each of them once.
- [ ] With [device authorization](./integration.md#browser-approval-for-a-device), the client checks the configured server, displays only its verification page and tagged user code, stops on cancellation or expiry, and keeps a successful session private. The browser authenticates the person, requires manual code entry and asks for explicit consent.
- [ ] Session tokens never appear in addresses or logs. Signing out calls the server, then clears the stored token and the account's data.
- [ ] A browser session in a cookie has `HttpOnly`, `Secure`, and `SameSite`, and changes need a CSRF defense.
- [ ] The client keeps the `device` token of a password sign-in for each account, also after signing out, and sends it with the next sign-in and password change. Without it, a stranger who knows the username can keep the person locked out.
- [ ] The client acts on `rekey` after a sign-in, or the operator knows that the OPAQUE setup cannot be rotated without locking people out.
- [ ] With sharing: the client opens `GET /auth/sharing` with the current keys only, never a retired one, and sends the sharing state with every rotation.
- [ ] With sharing: the client accepts an invitation only when the person says so, and the application gives an invited account nothing of the collection. Denied cases to test: an invited account reads the collection (`membership` is `None`), and an account is added again after it left.

## Record the Result

Fix what is wrong with a test that fails first. The tests worth having in every application: signed out, pending, disabled, another account, a token without the scope, for each ticket and stream, the same request after signing out, and for each route that needs its own second check, a held request: send the headers over a real connection, sign out, then send the body and expect `401`. When something is missing in RSAuth, open an issue here and do not work around it with SQL on the `auth` tables.
