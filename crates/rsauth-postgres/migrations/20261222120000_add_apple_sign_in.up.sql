-- add_apple_sign_in: Sign in with Apple links accounts under the provider `apple` (the issuer URL
-- and the `sub` claim), and a person who signed in with Apple can ask for approval with that
-- method.
ALTER TABLE auth.identities DROP CONSTRAINT identities_provider_check;
ALTER TABLE auth.identities ADD CONSTRAINT identities_provider_check
  CHECK (provider IN ('microsoft', 'oidc', 'google', 'apple'));

ALTER TABLE auth.signup_requests DROP CONSTRAINT signup_requests_method_check;
ALTER TABLE auth.signup_requests ADD CONSTRAINT signup_requests_method_check
  CHECK (method IN ('password', 'microsoft', 'oidc', 'google', 'apple', 'email'));
