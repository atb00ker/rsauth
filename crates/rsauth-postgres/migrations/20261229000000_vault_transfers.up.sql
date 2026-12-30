-- Vault transfers between two sessions of one account: a new device's short-lived request
-- (`recipient`), the open device that answers it (`approver`), and the sealed answer, which the
-- server cannot open and hands out once (`spent`). One per account; it goes with either session.
CREATE TABLE auth.vault_transfers (
  expires_at       timestamptz NOT NULL,
  next_poll        timestamptz NOT NULL,
  epoch            bigint      NOT NULL CHECK (epoch >= 1),
  attempts         integer     NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
  request_id       uuid        NOT NULL UNIQUE,
  user_id          uuid        PRIMARY KEY REFERENCES auth.vaults (user_id) ON DELETE CASCADE,
  recipient        uuid        NOT NULL REFERENCES auth.sessions (id) ON DELETE CASCADE,
  approver         uuid        REFERENCES auth.sessions (id) ON DELETE CASCADE,
  spent            boolean     NOT NULL DEFAULT false,
  origin           text        NOT NULL,
  kid              text        NOT NULL,
  encryption       text        NOT NULL,
  signing          text        NOT NULL,
  sealed           text,
  CHECK (approver IS NULL OR approver <> recipient),
  CHECK (sealed IS NULL OR (approver IS NOT NULL AND NOT spent))
);

CREATE INDEX vault_transfers_recipient_idx ON auth.vault_transfers (recipient);
CREATE INDEX vault_transfers_approver_idx ON auth.vault_transfers (approver);
