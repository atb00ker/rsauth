# Test Browser Approval for a Private Client

Use the disposable fixture to verify the real RSAuth verifier, the HTTP device routes, and the public Rust `DeviceAuthorization` helper together.

Run this on Linux with Docker, Node, Chromium and a disposable PostgreSQL instance. Install the workspace's pinned JavaScript tooling with `pnpm install --frozen-lockfile`. Give the fixture two unused local ports, or use its defaults 48542 and 48543.

```sh
DATABASE_URL=postgres://postgres:postgres@localhost:5433/postgres \
CHROMIUM_PATH=/usr/bin/chromium \
bash scripts/test-device-browser.sh
```

The runner starts an in-memory Dex issuer with a test-only identity and uses a database created by the facade suite. Chromium uses a virtual authenticator for passwordless passkey sign-in and for the WebAuthn-only second step after a password. Dex verifies the OpenID Connect authorization-code flow with PKCE and a server-bound nonce. The browser receives the displayed user codes and a separate fixture enrollment session. The private device code and resulting private-client session stay in Rust. The originating private client checks the issuing server and receives one revocable session through the public helper. The fixture also checks replay, expiry, cancellation and refusal.

The `Scheduled tests` workflow runs this every week, and on demand.

Set `RSAUTH_TEST_DEVICE_PORT` and `RSAUTH_TEST_DEVICE_PROVIDER_PORT` to change the two local ports. With a separate installed workspace, `RSAUTH_TEST_PLAYWRIGHT_MANIFEST` can point to its `packages/vault/package.json` for the pinned Playwright dependency.
