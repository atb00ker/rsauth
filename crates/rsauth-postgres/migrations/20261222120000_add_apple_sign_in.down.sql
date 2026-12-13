-- add_apple_sign_in: revert the .up.sql file. Fails while an Apple link or signup request exists.
ALTER TABLE auth.signup_requests DROP CONSTRAINT signup_requests_method_check;
ALTER TABLE auth.signup_requests ADD CONSTRAINT signup_requests_method_check
  CHECK (method IN ('password', 'microsoft', 'oidc', 'google', 'email'));

ALTER TABLE auth.identities DROP CONSTRAINT identities_provider_check;
ALTER TABLE auth.identities ADD CONSTRAINT identities_provider_check
  CHECK (provider IN ('microsoft', 'oidc', 'google'));
