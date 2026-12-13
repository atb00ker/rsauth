-- add_sealed_names: display names are stored sealed (ADR-020): XChaCha20-Poly1305 under
-- AUTH_NAME_KEY, which the database never sees, so SQL cannot seal them. Names stored before this
-- migration keep their text behind a 0x00 version byte (plain UTF-8, still to be sealed); the
-- facade seals them under the key at its next startup, before any service reads a name. Every
-- name written from now on starts with version 1 and the key id.
ALTER TABLE auth.users ALTER COLUMN display_name TYPE bytea
  USING '\x00'::bytea || convert_to(display_name, 'UTF8');

ALTER TABLE auth.users ADD CONSTRAINT users_display_name_check
  CHECK (length(display_name) > 1);
