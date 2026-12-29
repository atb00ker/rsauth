import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { createRequire } from "node:module";

const require = createRequire(
  process.env.RSAUTH_TEST_PLAYWRIGHT_MANIFEST ??
    new URL("../../../packages/vault/package.json", import.meta.url)
);
const { chromium } = require("playwright-core");
const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const { page, codes, root, issuer, client, password } = JSON.parse(
  Buffer.concat(chunks).toString("utf8")
);
const origin = new URL(page).origin;
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
const context = await browser.newContext();
const tab = await context.newPage();

async function browserAuth(kind, userCode) {
  await tab.goto(page);
  await tab.getByLabel("Device Code").fill(userCode);
  await tab.getByRole("button", { name: "Approve Device" }).click();
  // The fixture root session is for passkey enrollment. The device secret and the
  // resulting private-client session stay in Rust.
  return tab.evaluate(
    async ({ kind, root }) => {
      const encode = (bytes) =>
        btoa(String.fromCharCode(...new Uint8Array(bytes)))
          .replaceAll("+", "-")
          .replaceAll("/", "_")
          .replaceAll("=", "");
      async function bind(value) {
        return encode(
          await crypto.subtle.digest(
            "SHA-256",
            new TextEncoder().encode(`${location.origin}\n${value}`)
          )
        );
      }
      async function post(route, data, status, token) {
        const response = await fetch(route, {
          method: "POST",
          redirect: "error",
          headers: {
            "Content-Type": "application/json",
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
          },
          body: JSON.stringify(data),
        });
        if (response.status !== status)
          throw new Error(`${route} returned ${response.status}, expected ${status}`);
        if (status !== 204) return (await response.json()).data;
      }
      async function assertion(options) {
        const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON({
          ...options,
          challenge: await bind(options.challenge),
        });
        return (await navigator.credentials.get({ publicKey })).toJSON();
      }

      let token;
      if (kind === "passkey") {
        const options = await post(
          "/api/auth/mfa/webauthn/register/begin",
          { passkey: true },
          200,
          root
        );
        const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON({
          ...options,
          challenge: await bind(options.challenge),
        });
        const created = await navigator.credentials.create({ publicKey });
        await post(
          "/api/auth/mfa/webauthn/register/finish",
          { passkey: true, credential: created.toJSON() },
          201,
          root
        );
        const start = await post("/api/auth/passkey/begin", {}, 200);
        const credential = await assertion(start.options);
        ({ token } = await post(
          "/api/auth/passkey/finish",
          { token: start.token, credential },
          200
        ));
      } else {
        const step = await post("/fixture/password", {}, 202);
        if (step.factors.length !== 1 || step.factors[0] !== "webauthn")
          throw new Error("Expected WebAuthn as the only factor");
        const options = await post(
          "/api/auth/mfa/webauthn/begin",
          { challenge: step.challenge },
          200
        );
        const credential = await assertion(options);
        ({ token } = await post(
          "/api/auth/mfa/webauthn/finish",
          { challenge: step.challenge, credential },
          200
        ));
      }
      await post(
        "/api/auth/device/decision",
        {
          userCode: document.querySelector("input").value,
          approve: true,
        },
        204,
        token
      );
    },
    { kind, root }
  );
}

async function providerApproval(userCode) {
  const { authorization_endpoint, token_endpoint } = await (
    await fetch(`${issuer}/.well-known/openid-configuration`)
  ).json();
  const nonce = randomBytes(32).toString("base64url");
  const verifier = randomBytes(32).toString("base64url");
  const state = randomBytes(32).toString("base64url");
  const authorize = new URL(authorization_endpoint);
  authorize.search = new URLSearchParams({
    client_id: client,
    response_type: "code",
    redirect_uri: page,
    scope: "openid profile email",
    nonce: createHash("sha256").update(`${origin}\n${nonce}`).digest("base64url"),
    state,
    code_challenge_method: "S256",
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
  });
  await tab.goto(authorize.href);
  await tab.locator('input[name="login"]').fill("device@example.test");
  await tab.locator('input[name="password"]').fill(password);
  await tab.locator('button[type="submit"]').click();
  await tab.waitForURL((url) => url.origin === origin && url.searchParams.has("code"));
  const callback = new URL(tab.url());
  assert.equal(callback.searchParams.get("state") === state, true, "provider response state");
  const response = await fetch(token_endpoint, {
    method: "POST",
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: callback.searchParams.get("code"),
      client_id: client,
      redirect_uri: page,
      code_verifier: verifier,
    }),
  });
  assert.equal(response.status, 200, "provider issues a token");
  const { id_token: idToken } = await response.json();
  await tab.goto(page);
  await tab.getByLabel("Device Code").fill(userCode);
  await tab.getByRole("button", { name: "Approve Device" }).click();
  await tab.evaluate(
    async ({ idToken, nonce }) => {
      const signed = await fetch("/api/auth/oidc/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ idToken, nonce }),
      });
      if (signed.status !== 200)
        throw new Error(`OpenID Connect sign-in returned ${signed.status}`);
      const {
        data: { token },
      } = await signed.json();
      const approved = await fetch("/api/auth/device/decision", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ userCode: document.querySelector("input").value, approve: true }),
      });
      if (approved.status !== 204)
        throw new Error(`OpenID Connect approval returned ${approved.status}`);
    },
    { idToken, nonce }
  );
}

let phase = "virtual authenticator setup";
try {
  const cdp = await context.newCDPSession(tab);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  phase = "passkey sign-in";
  await browserAuth("passkey", codes[0]);
  phase = "WebAuthn second factor";
  await browserAuth("mfa", codes[1]);
  phase = "OpenID Connect sign-in";
  await providerApproval(codes[2]);
} catch {
  process.stderr.write(`Device browser fixture failed during ${phase}.\n`);
  process.exitCode = 1;
} finally {
  await browser.close();
}
