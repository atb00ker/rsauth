-- add_sealed_names: revert the .up.sql file. SQL cannot open a sealed name (the key is not in
-- the database), so only names still in plain text (version 0) come back; a sealed name becomes
-- the account's username. Export the names through the application first to keep them.
ALTER TABLE auth.users DROP CONSTRAINT users_display_name_check;

ALTER TABLE auth.users ALTER COLUMN display_name TYPE text
  USING CASE
    WHEN get_byte(display_name, 0) = 0 THEN convert_from(substring(display_name FROM 2), 'UTF8')
    ELSE username
  END;
