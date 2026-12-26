-- Device sessions cannot themselves decide grants. Existing interactive sessions retain access.
ALTER TABLE auth.sessions ADD COLUMN via_device boolean NOT NULL DEFAULT false;

-- Short-lived RFC 8628 requests. Ending the approving session withdraws its open approval.
CREATE TABLE auth.device_requests (
  expires_at       timestamptz NOT NULL,
  next_poll        timestamptz NOT NULL,
  interval_seconds integer     NOT NULL CHECK (interval_seconds >= 5),
  approved_by      uuid        REFERENCES auth.sessions (id) ON DELETE CASCADE,
  refused          boolean     NOT NULL DEFAULT false,
  device_hash      bytea       PRIMARY KEY,
  user_hash        bytea       NOT NULL UNIQUE,
  client_id        text        NOT NULL,
  verification_uri text        NOT NULL,
  CHECK (NOT refused OR approved_by IS NULL)
);

CREATE INDEX device_requests_expires_at_idx ON auth.device_requests (expires_at);
CREATE INDEX device_requests_approved_by_idx ON auth.device_requests (approved_by);
