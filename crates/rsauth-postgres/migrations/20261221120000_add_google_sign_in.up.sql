-- add_google_sign_in: Google sign-in links accounts under the provider `google` (the issuer URL and
-- the `sub` claim, like OpenID Connect), and a person who signed in with Google can ask for
-- approval with that method.
ALTER TABLE auth.identities DROP CONSTRAINT identities_provider_check;
ALTER TABLE auth.identities ADD CONSTRAINT identities_provider_check
  CHECK (provider IN ('microsoft', 'oidc', 'google'));

ALTER TABLE auth.signup_requests DROP CONSTRAINT signup_requests_method_check;
ALTER TABLE auth.signup_requests ADD CONSTRAINT signup_requests_method_check
  CHECK (method IN ('password', 'microsoft', 'oidc', 'google', 'email'));
