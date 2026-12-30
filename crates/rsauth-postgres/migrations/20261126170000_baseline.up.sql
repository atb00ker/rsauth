-- baseline: every RsAuth table in the `auth` schema. The schema itself is created by the migrator
-- (`create_schema("auth")`), which also keeps its history in `auth._sqlx_migrations`. Columns
-- follow .claude/rules/postgres-column-alignment.md. Binary values the server never reads (vault
-- wraps, seals) are stored as the base64url text clients send.

-- Accounts. `id` is part of the database contract (ADR-025): application tables may declare
-- `REFERENCES auth.users (id) ON DELETE CASCADE`. access_ended_at is when the account's lasting
-- credentials last ended, those of the application too. pending_since is set while an account waits for
-- approval (NULL: approved). email is lowercase; email_verified_at is when its owner proved they
-- read mail sent there, and only a verified address selects an account for email sign-in.
-- display_name is sealed (ADR-020): XChaCha20-Poly1305 under a key derived from
-- AUTH_ENCRYPTION_KEY, which the database never sees, behind a version byte and the key id.
CREATE TABLE auth.users (
  created_at           timestamptz NOT NULL,
  updated_at           timestamptz NOT NULL,
  disabled_at          timestamptz,
  last_failed_login_at timestamptz,
  locked_until         timestamptz,
  pending_since        timestamptz,
  email_verified_at    timestamptz,
  access_ended_at      timestamptz,
  failed_login_count   integer     NOT NULL DEFAULT 0,
  lockout_count        integer     NOT NULL DEFAULT 0,
  failed_streak        integer     NOT NULL DEFAULT 0,
  id                   uuid        PRIMARY KEY,
  username             text        NOT NULL,
  display_name         bytea       NOT NULL CONSTRAINT users_display_name_check
                                   CHECK (octet_length(display_name) > 9),
  role                 text        NOT NULL CHECK (role IN ('administrator', 'manager', 'user')),
  email                text
);

-- Usernames are stored as typed and unique case-insensitively; lookups use the same expression.
CREATE UNIQUE INDEX users_username_key ON auth.users (lower(username));
-- The setup state, which anyone may ask for, counts these.
CREATE INDEX users_administrators_idx ON auth.users (id)
  WHERE role = 'administrator' AND disabled_at IS NULL AND pending_since IS NULL;

-- The accounts with these usernames, for a lookup inside a query or transaction of the application
-- (part of the database contract, ADR-025).
CREATE FUNCTION auth.accounts_named(usernames text[])
RETURNS TABLE (id uuid, is_active boolean)
LANGUAGE sql STABLE
AS $$
  SELECT u.id, u.disabled_at IS NULL AND u.pending_since IS NULL
  FROM auth.users u
  WHERE lower(u.username) = ANY (ARRAY(SELECT lower(name) FROM unnest(usernames) AS name))
$$;

-- One account per verified address, compared case-insensitively.
CREATE UNIQUE INDEX users_email_key ON auth.users (lower(email))
  WHERE email_verified_at IS NOT NULL;

-- Signed-in devices. `id` is part of the database contract (ADR-025): what an application keeps for
-- one session may declare `REFERENCES auth.sessions (id) ON DELETE CASCADE`. Only the SHA-256 hash of the bearer token is stored. stepped_up_at is the
-- last step-up of the session to aal2 (NULL until one).
CREATE TABLE auth.sessions (
  created_at    timestamptz NOT NULL,
  last_used_at  timestamptz NOT NULL,
  expires_at    timestamptz NOT NULL,
  stepped_up_at timestamptz,
  -- When the person last confirmed their password, or a mailed code, in this session.
  proven_at     timestamptz,
  id            uuid        PRIMARY KEY,
  user_id       uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  token_hash    bytea       NOT NULL UNIQUE,
  -- Another session moved the password record since (ADR-017), so this session's device holds an
  -- export key that no longer opens anything (ADR-016).
  outdated      boolean     NOT NULL DEFAULT false,
  assurance     text        NOT NULL CHECK (assurance IN ('aal1', 'aal2')),
  ip            inet,
  user_agent    text        NOT NULL DEFAULT '',
  methods       text[]      NOT NULL
);

CREATE INDEX sessions_user_id_idx ON auth.sessions (user_id);
CREATE INDEX sessions_expires_at_idx ON auth.sessions (expires_at);

-- Personal access tokens of service clients (ADR-022): the SHA-256 of the token, never the
-- token, with fixed scopes and a fixed expiry.
CREATE TABLE auth.access_tokens (
  created_at   timestamptz NOT NULL,
  expires_at   timestamptz NOT NULL,
  last_used_at timestamptz,
  id           uuid        PRIMARY KEY,
  user_id      uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  token_hash   bytea       NOT NULL UNIQUE,
  name         text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
  scopes       text[]      NOT NULL
    CHECK (cardinality(scopes) >= 1 AND scopes <@ ARRAY['read', 'write']::text[])
);

CREATE INDEX access_tokens_user_id_idx ON auth.access_tokens (user_id);
CREATE INDEX access_tokens_expires_at_idx ON auth.access_tokens (expires_at);

-- The failed sign-in state of usernames that have no account, and of devices that signed in
-- before (keyed by `device:` and the hex of the token hash, which no username can be, so they
-- count apart from the account). Accounts keep this state on auth.users. A username without one
-- keeps the same columns here, keyed by its lowercase form, so
-- it locks exactly like a real account on every instance and across restarts, and lockout cannot
-- reveal which usernames exist. `AuthService::purge` deletes rows that no longer count.
CREATE TABLE auth.login_failures (
  last_failed_login_at timestamptz,
  locked_until         timestamptz,
  failed_login_count   integer     NOT NULL DEFAULT 0,
  lockout_count        integer     NOT NULL DEFAULT 0,
  failed_streak        integer     NOT NULL DEFAULT 0,
  username             text        PRIMARY KEY
);

-- Links between provider identities and accounts, by the provider's stable ids (for Microsoft
-- the tenant id and the object id; for OpenID Connect, Google, Apple, Okta, and Auth0 the issuer URL and the
-- `sub` claim; for forward auth the configured provider name and the asserted user), never
-- by the email, which people and directory administrators can change.
CREATE TABLE auth.identities (
  created_at timestamptz NOT NULL,
  user_id    uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  provider   text        NOT NULL CHECK (provider IN ('microsoft', 'oidc', 'google', 'apple', 'okta', 'auth0', 'forward')),
  tenant     text        NOT NULL,
  subject    text        NOT NULL,
  PRIMARY KEY (provider, tenant, subject)
);

CREATE INDEX identities_user_id_idx ON auth.identities (user_id);

-- What may be used once and was used, by hash, until it would be refused anyway (`expires_at`):
-- ID tokens that OpenID Connect sign-in exchanged for a session (ADR-005; deleted again when that
-- exchange fails) and captcha answers of requests for mails (ADR-006). Inserted if absent before
-- the use, so each counts once in the whole deployment; purged with the other expired rows.
CREATE TABLE auth.replays (
  expires_at timestamptz NOT NULL,
  token_hash bytea       PRIMARY KEY
);

CREATE INDEX replays_expires_at_idx ON auth.replays (expires_at);

-- Mailed challenges (ADR-006, ADR-013): an 8-character code and a link token, of which only
-- SHA-256 hashes are stored. `sign_in` challenges belong to an address; `change` challenges
-- confirm a new address for an account, and `recover` ones recover its password. A challenge is
-- redeemed once (`consumed_at`), and ends after `expires_at` or too many wrong codes
-- (`attempts`), which count against the challenge whose handle came with them (`request_hash`, the
-- SHA-256 hash of what the start answered). mailbox is the address without a `+tag`
-- (`Email::mailbox`), the key the per-address sending limit counts by, so plus-addressed variants
-- of one mailbox share one limit. device is the known device that asked, the id from its
-- token, whose requests count on their own; null for every other request.
CREATE TABLE auth.email_challenges (
  created_at   timestamptz NOT NULL,
  expires_at   timestamptz NOT NULL,
  consumed_at  timestamptz,
  attempts     integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  id           uuid        PRIMARY KEY,
  user_id      uuid        REFERENCES auth.users (id) ON DELETE CASCADE,
  device       uuid,
  code_hash    bytea       NOT NULL,
  token_hash   bytea       NOT NULL UNIQUE,
  request_hash bytea       NOT NULL UNIQUE,
  purpose      text        NOT NULL CHECK (purpose IN ('sign_in', 'change', 'recover')),
  email        text        NOT NULL,
  mailbox      text        NOT NULL,
  -- A recovery belongs to an account, or to nobody: every address has a row, mailed or not.
  CHECK (CASE purpose WHEN 'change' THEN user_id IS NOT NULL WHEN 'sign_in' THEN user_id IS NULL ELSE true END)
);

CREATE INDEX email_challenges_email_idx ON auth.email_challenges (email, created_at);
CREATE INDEX email_challenges_mailbox_idx ON auth.email_challenges (mailbox, created_at);
CREATE INDEX email_challenges_user_created_idx ON auth.email_challenges (user_id, created_at)
  WHERE user_id IS NOT NULL;
CREATE INDEX email_challenges_expires_at_idx ON auth.email_challenges (expires_at);

-- The end-to-end encryption vault (ADR-007), one per account: the key id of the data key, the
-- epoch that guards every change, the verifier of the proof of key possession (SHA-256 of the
-- proof), the client's seal, and the scheme that names how the client derives all of them
-- (ADR-018; a later scheme widens the check). `user_id` is part of the database contract (ADR-025):
-- records that nobody can read without the vault may declare `REFERENCES auth.vaults (user_id)`.
CREATE TABLE auth.vaults (
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  epoch      bigint      NOT NULL CHECK (epoch >= 1),
  user_id    uuid        PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  kid        text        NOT NULL,
  verifier   text        NOT NULL,
  seal       text        NOT NULL,
  scheme     text        NOT NULL CONSTRAINT vaults_scheme_check CHECK (scheme IN ('rsauth/v1'))
);

-- The data key wrapped under one key per slot. Slot ids are chosen by clients, so they are
-- unique per vault only. The server slot (ADR-029) has no wrap: it says that the server can open
-- the account, with its copy in auth.vault_server_keys. Passphrase slots carry Argon2id parameters, security key slots a PRF
-- salt, a credential id, and the relying party id of the credential (ADR-012), password slots
-- (ADR-016) the HKDF salt and the SHA-256 of the credential identifier of the OPAQUE record the
-- wrap was made against (`password_record`, so the server can tell a client the slot is stale);
-- the other columns stay empty. The server checks the shape of rp_id only; clients seal it.
CREATE TABLE auth.vault_slots (
  created_at      timestamptz NOT NULL,
  updated_at      timestamptz NOT NULL,
  last_used_at    timestamptz,
  kdf_memory      integer,
  kdf_passes      integer,
  kdf_lanes       integer,
  id              uuid        NOT NULL,
  user_id         uuid        NOT NULL REFERENCES auth.vaults (user_id) ON DELETE CASCADE,
  kind            text        NOT NULL CONSTRAINT vault_slots_kind_check
                              CHECK (kind IN ('passphrase', 'recovery_key', 'security_key', 'password', 'server')),
  scheme          text        NOT NULL,
  label           text        NOT NULL DEFAULT '',
  kdf_alg         text,
  kdf_salt        text,
  prf_salt        text,
  credential_id   text,
  rp_id           text,
  salt            text,
  wrap            text,
  password_record bytea       CHECK (octet_length(password_record) = 32),
  PRIMARY KEY (user_id, id),
  CHECK (CASE WHEN kind = 'passphrase'
    THEN num_nulls(kdf_alg, kdf_memory, kdf_passes, kdf_lanes, kdf_salt) = 0
    ELSE num_nonnulls(kdf_alg, kdf_memory, kdf_passes, kdf_lanes, kdf_salt) = 0 END),
  CHECK (CASE WHEN kind = 'security_key'
    THEN num_nulls(prf_salt, credential_id, rp_id) = 0
    ELSE num_nonnulls(prf_salt, credential_id, rp_id) = 0 END),
  CONSTRAINT vault_slots_password_check CHECK (CASE WHEN kind = 'password'
    THEN num_nulls(salt, password_record) = 0
    ELSE num_nonnulls(salt, password_record) = 0 END),
  CONSTRAINT vault_slots_rp_id_check CHECK (length(rp_id) BETWEEN 1 AND 253),
  CONSTRAINT vault_slots_server_check CHECK ((wrap IS NULL) = (kind = 'server'))
);

CREATE UNIQUE INDEX vault_slots_passphrase_key ON auth.vault_slots (user_id)
  WHERE kind = 'passphrase';
CREATE UNIQUE INDEX vault_slots_password_key ON auth.vault_slots (user_id)
  WHERE kind = 'password';
CREATE UNIQUE INDEX vault_slots_server_key ON auth.vault_slots (user_id)
  WHERE kind = 'server';
CREATE UNIQUE INDEX vault_slots_credential_key ON auth.vault_slots (user_id, credential_id)
  WHERE credential_id IS NOT NULL;

-- The server's copies of data keys (ADR-029), encrypted with AUTH_ENCRYPTION_KEY, for accounts
-- with a server slot. A slot without a row, or with one that no longer opens, is stale.
CREATE TABLE auth.vault_server_keys (
  created_at timestamptz NOT NULL,
  user_id    uuid        PRIMARY KEY REFERENCES auth.vaults (user_id) ON DELETE CASCADE,
  sealed     bytea       NOT NULL
);

-- The keys each account's vaults no longer use (ADR-023), with the epoch of their last header: a
-- vault created again starts above it, so a client's rollback check never sees the epoch go back.
-- A rotation stores the key that replaced it, seal, the client's proof that a holder of the key
-- retired it, and the old key wrapped under the new one. All three are empty when the person
-- started over without the key.
CREATE TABLE auth.vault_retired_keys (
  retired_at timestamptz NOT NULL,
  epoch      bigint      NOT NULL CHECK (epoch >= 1),
  user_id    uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  kid        text        NOT NULL,
  seal       text,
  next_kid   text,
  wrap       text,
  PRIMARY KEY (user_id, kid),
  CONSTRAINT vault_retired_keys_next_check CHECK (num_nulls(seal, next_kid, wrap) IN (0, 3))
);

CREATE INDEX vault_retired_keys_started_over_idx ON auth.vault_retired_keys (retired_at)
  WHERE next_kid IS NULL;

-- Sharing between encrypted accounts (ADR-024). Everything here is made by clients: the server
-- stores public keys, signed headers, and wrapped keys it cannot open.

-- An account's sharing key: the public halves, the private one sealed under the vault's data key
-- (kid), and what the account knows about others, sealed. revision guards every change. The key
-- goes with the vault, and the memberships go with the key.
CREATE TABLE auth.sharing_keys (
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  revision   bigint      NOT NULL CHECK (revision >= 1),
  user_id    uuid        PRIMARY KEY REFERENCES auth.vaults (user_id) ON DELETE CASCADE,
  kid        text        NOT NULL,
  scheme     text        NOT NULL CONSTRAINT sharing_keys_scheme_check
                         CHECK (scheme IN ('rsauth/sharing/v1')),
  encryption text        NOT NULL,
  signing    text        NOT NULL,
  -- The server's hash of the account and its public key, base64url, reported for each member of a
  -- group.
  fingerprint text       NOT NULL,
  sealed     text        NOT NULL,
  trust      text        NOT NULL,
  -- The earlier signing key's Ed25519 signature over this key, base64url, made by the device that
  -- turned on end-to-end encryption. NULL after a fresh start or a replacement.
  vouch      text        CONSTRAINT sharing_keys_vouch_check CHECK (length(vouch) = 86)
);

-- The number of the last change of any group, and a random id for the past of this database.
CREATE TABLE auth.sharing_clock (
  position bigint  NOT NULL CHECK (position >= 0),
  history  uuid    NOT NULL,
  id       boolean PRIMARY KEY CHECK (id)
);
INSERT INTO auth.sharing_clock (position, history, id) VALUES (0, gen_random_uuid(), true);

-- Groups. epoch 0 is a private group: only owner_id has its key, sealed in own. A shared group has
-- headers. parent_id is the group it lies in, slot its key under the parent's key.
CREATE TABLE auth.sharing_groups (
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  epoch      bigint      NOT NULL CHECK (epoch >= 0),
  position   bigint      NOT NULL CHECK (position >= 1),
  placed     bigint      NOT NULL CHECK (placed >= 1),
  id         uuid        PRIMARY KEY,
  parent_id  uuid        REFERENCES auth.sharing_groups (id) ON DELETE SET NULL,
  owner_id   uuid        REFERENCES auth.sharing_keys (user_id) ON DELETE CASCADE,
  kid        text        NOT NULL,
  own        text,
  slot       text,
  CONSTRAINT sharing_groups_parent_check CHECK (parent_id <> id),
  CONSTRAINT sharing_groups_private_check
    CHECK ((epoch = 0) = (owner_id IS NOT NULL) AND (owner_id IS NULL) = (own IS NULL)),
  CONSTRAINT sharing_groups_slot_check CHECK (slot IS NULL OR epoch > 0)
);
CREATE INDEX sharing_groups_position_idx ON auth.sharing_groups (position);
CREATE INDEX sharing_groups_owner_id_idx ON auth.sharing_groups (owner_id, position)
  WHERE owner_id IS NOT NULL;
CREATE INDEX sharing_groups_parent_id_idx ON auth.sharing_groups (parent_id, position)
  WHERE parent_id IS NOT NULL;

-- Who could see a group and cannot any more, so that their devices drop it. No reference to the
-- group, which may be gone itself.
CREATE TABLE auth.sharing_gone (
  position bigint NOT NULL CHECK (position >= 1),
  user_id  uuid   NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  group_id uuid   NOT NULL,
  PRIMARY KEY (user_id, group_id)
);
CREATE INDEX sharing_gone_position_idx ON auth.sharing_gone (user_id, position);

-- Every header of a group, as a manager signed it: clients check that each one follows the one
-- before it.
CREATE TABLE auth.sharing_headers (
  created_at timestamptz NOT NULL,
  epoch      bigint      NOT NULL CHECK (epoch >= 1),
  position   bigint      NOT NULL CHECK (position >= 1),
  group_id   uuid        NOT NULL REFERENCES auth.sharing_groups (id) ON DELETE CASCADE,
  header     text        NOT NULL,
  signature  text        NOT NULL,
  PRIMARY KEY (group_id, epoch)
);

-- Who is in a group now or invited to it, since which epoch, and the current group key wrapped
-- for them. accepted is false until they accept the invitation, and until then invited_by says who
-- sent it, while that account exists.
CREATE TABLE auth.sharing_members (
  joined_at    timestamptz NOT NULL,
  joined_epoch bigint      NOT NULL CHECK (joined_epoch >= 1),
  position     bigint      NOT NULL CHECK (position >= 1),
  group_id     uuid        NOT NULL REFERENCES auth.sharing_groups (id) ON DELETE CASCADE,
  user_id      uuid        NOT NULL REFERENCES auth.sharing_keys (user_id) ON DELETE CASCADE,
  invited_by   uuid        REFERENCES auth.users (id) ON DELETE SET NULL,
  manager      boolean     NOT NULL,
  accepted     boolean     NOT NULL,
  sealed       text        NOT NULL,
  PRIMARY KEY (group_id, user_id),
  CONSTRAINT sharing_members_invited_by_check CHECK (invited_by IS NULL OR NOT accepted)
);

CREATE INDEX sharing_members_user_id_idx ON auth.sharing_members (user_id);
-- The open invitations of an account, which are limited, also from each other account.
CREATE INDEX sharing_members_invited_idx ON auth.sharing_members (user_id, invited_by)
  WHERE NOT accepted;
CREATE INDEX sharing_members_invited_by_idx ON auth.sharing_members (invited_by)
  WHERE invited_by IS NOT NULL;

-- Who left a group, or declined it: they are not invited again until they ask.
CREATE TABLE auth.sharing_departures (
  left_at  timestamptz NOT NULL,
  group_id uuid        NOT NULL REFERENCES auth.sharing_groups (id) ON DELETE CASCADE,
  user_id  uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  PRIMARY KEY (group_id, user_id)
);

CREATE INDEX sharing_departures_user_id_idx ON auth.sharing_departures (user_id);

-- The earlier keys of a group, wrapped under their successors, in the order in which they were replaced.
CREATE TABLE auth.sharing_past_keys (
  retired_at timestamptz NOT NULL,
  position   bigint      NOT NULL CHECK (position >= 1),
  group_id   uuid        NOT NULL REFERENCES auth.sharing_groups (id) ON DELETE CASCADE,
  kid        text        NOT NULL,
  next_kid   text        NOT NULL,
  wrap       text        NOT NULL,
  PRIMARY KEY (group_id, kid)
);

-- Two-factor authentication (ADR-008): every table exists whether or not AUTH_MFA is on.

-- One authenticator app per account. The secret is the XChaCha20-Poly1305 nonce and ciphertext
-- under AUTH_MFA_KEY, with the account id as associated data. Only confirmed rows are factors;
-- last_step is the newest accepted time step, so a code never works twice.
CREATE TABLE auth.totp_factors (
  created_at   timestamptz NOT NULL,
  confirmed_at timestamptz,
  last_step    bigint      NOT NULL DEFAULT 0,
  user_id      uuid        PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  secret       bytea       NOT NULL
);

-- Single-use recovery codes, stored as HMAC-SHA256 under a key derived from AUTH_MFA_KEY.
CREATE TABLE auth.recovery_codes (
  created_at timestamptz NOT NULL,
  used_at    timestamptz,
  user_id    uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  code_hash  bytea       NOT NULL,
  PRIMARY KEY (user_id, code_hash)
);

-- Second-step challenges between a correct first factor and the second one, by the SHA-256 of
-- the challenge token. `proof` is a keyed hash of what the first factor proved (the password
-- record's credential identifier or the mailed address); the challenge works only while the
-- account still has it. Consumed (deleted) once; `AuthService::purge` deletes expired ones.
CREATE TABLE auth.mfa_challenges (
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  user_id    uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  token_hash bytea       PRIMARY KEY,
  proof      bytea       NOT NULL CHECK (length(proof) = 32),
  purpose    text        NOT NULL CHECK (purpose IN ('verify', 'enroll')),
  method     text        NOT NULL CHECK (method IN ('password', 'email'))
);

CREATE INDEX mfa_challenges_user_id_idx ON auth.mfa_challenges (user_id);
CREATE INDEX mfa_challenges_expires_at_idx ON auth.mfa_challenges (expires_at);

-- The lockout of the second step, apart from the password lockout on auth.users.
CREATE TABLE auth.mfa_failures (
  last_failed_at timestamptz,
  locked_until   timestamptz,
  failed_count   integer     NOT NULL DEFAULT 0,
  lockout_count  integer     NOT NULL DEFAULT 0,
  user_id        uuid        PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE
);

-- Security keys and passkeys (ADR-009, ADR-015). credential_id is the id the authenticator
-- chose, unique across accounts; public_key is the COSE key from the attestation. sign_count is
-- the authenticator's counter at the last accepted use (0 when it keeps none). discoverable is
-- NULL when the browser did not report credProps. sign_in marks a key registered as a sign-in
-- passkey (a discoverable credential that verified the user); passkey sign-in finds the account
-- by user_handle. The tables exist whether or not AUTH_MFA_WEBAUTHN or `passkey` is on.
CREATE TABLE auth.passkeys (
  created_at      timestamptz NOT NULL,
  last_used_at    timestamptz,
  sign_count      bigint      NOT NULL DEFAULT 0 CHECK (sign_count BETWEEN 0 AND 4294967295),
  id              uuid        PRIMARY KEY,
  user_id         uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  backup_eligible boolean     NOT NULL DEFAULT false,
  backup_state    boolean     NOT NULL DEFAULT false,
  discoverable    boolean,
  sign_in         boolean     NOT NULL DEFAULT false,
  credential_id   bytea       NOT NULL CONSTRAINT passkeys_credential_id_key UNIQUE
                              CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
  public_key      bytea       NOT NULL,
  aaguid          bytea       NOT NULL CHECK (octet_length(aaguid) = 16),
  user_handle     bytea       NOT NULL CHECK (octet_length(user_handle) BETWEEN 1 AND 64),
  label           text        NOT NULL CHECK (char_length(label) BETWEEN 1 AND 64),
  transports      text[]      NOT NULL DEFAULT '{}'
);

CREATE INDEX passkeys_user_id_idx ON auth.passkeys (user_id);

-- The server side of a WebAuthn ceremony of an account: the challenge sent to the browser, one
-- per account and purpose (a new one replaces it), bound to what started it (the SHA-256 hash of
-- a sign-in challenge token, or a session id). Taken (deleted) once; `AuthService::purge`
-- deletes expired ones.
CREATE TABLE auth.webauthn_challenges (
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  user_id    uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  purpose    text        NOT NULL CHECK (purpose IN ('verify', 'step_up', 'register')),
  binding    bytea       NOT NULL,
  challenge  bytea       NOT NULL,
  PRIMARY KEY (user_id, purpose)
);

CREATE INDEX webauthn_challenges_expires_at_idx ON auth.webauthn_challenges (expires_at);

-- The server side of a usernameless passkey sign-in ceremony, which belongs to no account yet:
-- the challenge sent to the browser, by the SHA-256 hash of the token the client holds. Taken
-- (deleted) once; `AuthService::purge` deletes expired ones.
CREATE TABLE auth.passkey_challenges (
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  token_hash bytea       PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  challenge  bytea       NOT NULL CHECK (octet_length(challenge) BETWEEN 16 AND 64)
);

CREATE INDEX passkey_challenges_expires_at_idx ON auth.passkey_challenges (expires_at);

-- OPAQUE password authentication (ADR-011), the only password protocol. One record per account
-- with a password: record is the client's registration upload (its public key, masking key, and
-- envelope); the server cannot open it. identifier is the random credential identifier the
-- server's OPRF key derives from; suite names the protocol version and cipher suite; server_key
-- is the server's public key (base64url) when the record was made, so a change of
-- AUTH_OPAQUE_KEY shows. Administrators count the records under each server key (ADR-017).
CREATE TABLE auth.opaque_credentials (
  created_at timestamptz NOT NULL,
  changed_at timestamptz NOT NULL,
  user_id    uuid        PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  suite      text        NOT NULL CHECK (suite IN ('opaque-v1')),
  server_key text        NOT NULL CHECK (char_length(server_key) BETWEEN 1 AND 256),
  identifier bytea       NOT NULL CHECK (octet_length(identifier) BETWEEN 1 AND 255),
  record     bytea       NOT NULL CHECK (octet_length(record) BETWEEN 1 AND 4096)
);

CREATE INDEX opaque_credentials_server_key_idx ON auth.opaque_credentials (server_key);

-- The server's side of an OPAQUE exchange between its two round trips, under the SHA-256 hash of
-- the token the client got: a sign-in or password change (with the reservation it made in the
-- lockout counters, and the client IP key and window it counted a failure against), a
-- registration, or an enrollment (with the hash of the enrollment token it spends at the
-- finish). A sign-in that proves a record made under the previous setup
-- (`AUTH_OPAQUE_KEY_PREVIOUS`) stores a `rekey-grant`, and the grant starts a `rekey`, the
-- registration of the same password under the current setup (ADR-017); both keep the credential
-- identifier of the record the sign-in proved (`proved`). Taken (deleted) once;
-- `AuthService::purge` deletes expired ones.
CREATE TABLE auth.opaque_states (
  created_at    timestamptz NOT NULL,
  expires_at    timestamptz NOT NULL,
  locked_until  timestamptz,
  ip_counted_at timestamptz,
  failures      integer     NOT NULL DEFAULT 0 CHECK (failures >= 0),
  user_id       uuid        REFERENCES auth.users (id) ON DELETE CASCADE,
  token_hash    bytea       PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  purpose       text        NOT NULL
                            CHECK (purpose IN ('login', 'register', 'change', 'enroll', 'rekey-grant', 'rekey')),
  username      text,
  identifier    bytea,
  state         bytea,
  enrollment    bytea       CHECK (octet_length(enrollment) = 32),
  proved        bytea,
  ip            inet,
  device        bytea       CHECK (octet_length(device) = 32),
  CHECK ((ip IS NULL) = (ip_counted_at IS NULL))
);

CREATE INDEX opaque_states_expires_at_idx ON auth.opaque_states (expires_at);
CREATE INDEX opaque_states_user_id_idx ON auth.opaque_states (user_id);

-- An account's pending enrollment: the SHA-256 hash of the single-use token an administrator
-- handed out with a new account or a password reset, with which the user registers an OPAQUE
-- password. One per account (a new one replaces it); spent in the transaction that stores the
-- record; `AuthService::purge` deletes expired ones. The token itself is never stored.
CREATE TABLE auth.opaque_enrollments (
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  user_id    uuid        PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  token_hash bytea       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32)
);

CREATE INDEX opaque_enrollments_expires_at_idx ON auth.opaque_enrollments (expires_at);

-- Self-signup with administrator approval (ADR-014): what a pending account told the
-- administrators about itself, one per account: the contact address (verified, when the sign-in
-- method proved it), a short note, and the method it signed up with. approve_hash and
-- reject_hash are the SHA-256 hashes of the two single-use tokens of the approval mail; a new
-- request replaces both. Deleted with the account, and once the account is approved or rejected.
-- The tokens themselves are never stored.
CREATE TABLE auth.signup_requests (
  created_at   timestamptz NOT NULL,
  updated_at   timestamptz NOT NULL,
  expires_at   timestamptz NOT NULL,
  user_id      uuid        PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  verified     boolean     NOT NULL DEFAULT false,
  method       text        NOT NULL CHECK (method IN ('password', 'microsoft', 'oidc', 'google', 'apple', 'okta', 'auth0', 'email', 'forward')),
  email        text        CHECK (char_length(email) BETWEEN 3 AND 254),
  note         text        CHECK (char_length(note) <= 1000),
  approve_hash bytea       NOT NULL UNIQUE CHECK (octet_length(approve_hash) = 32),
  reject_hash  bytea       NOT NULL UNIQUE CHECK (octet_length(reject_hash) = 32)
);

-- Devices that signed in to an account with its password: the SHA-256 hash of the random device
-- token each one keeps, and the credential identifier of the record it proved, so a new password
-- forgets them. An account keeps the 20 used last. The token itself is never stored.
CREATE TABLE auth.devices (
  used_at    timestamptz NOT NULL,
  user_id    uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  token_hash bytea       PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  identifier bytea       NOT NULL
);

CREATE INDEX devices_user_id_idx ON auth.devices (user_id);

-- Lifts the lock of an account and of its devices and starts their counts again; false when
-- there is no such account. The way in for an operator whose only administrator is locked out:
--   SELECT auth.unlock_account(id) FROM auth.users WHERE lower(username) = lower('root');
CREATE FUNCTION auth.unlock_account(account uuid)
RETURNS boolean
LANGUAGE sql
AS $$
  DELETE FROM auth.login_failures
  WHERE username IN (
    SELECT 'device:' || encode(d.token_hash, 'hex') FROM auth.devices d WHERE d.user_id = account
  );
  WITH done AS (
    UPDATE auth.users SET failed_login_count = 0, lockout_count = 0, failed_streak = 0,
      last_failed_login_at = NULL, locked_until = NULL
    WHERE id = account
    RETURNING 1
  )
  SELECT EXISTS (SELECT 1 FROM done)
$$;
