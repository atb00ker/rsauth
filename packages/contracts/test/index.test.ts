// Parses sample payloads with the Zod schemas. The response samples are copies of what the
// example server answered (`make example`), including timestamps with six and nine fractional
// digits as serde and Postgres write them. Run with `pnpm test` (Node strips the types).

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, test } from "node:test";
import {
  AUTH_ERROR_CODES,
  accessTokenListBodySchema,
  authRoutes,
  bindToServer,
  changeVaultRequestSchema,
  codeForServer,
  createAccessTokenRequestSchema,
  createdAccessTokenBodySchema,
  createdReadCredentialBodySchema,
  createReadCredentialRequestSchema,
  createVaultRequestSchema,
  deviceCodeResponseSchema,
  deviceDecisionRequestSchema,
  deviceTokenRequestSchema,
  deviceTokenResponseSchema,
  emailCaptchaResponseSchema,
  emailChangeBodySchema,
  emailDeviceBodySchema,
  emailStartBodySchema,
  emailStartRequestSchema,
  emailVerifyRequestSchema,
  enrollmentBodySchema,
  enrollPassword,
  errorResponseSchema,
  factorRemovalRequestSchema,
  forwardSetupRequestSchema,
  hasRole,
  inviteUserRequestSchema,
  isMfaChallenge,
  MFA_FACTORS,
  mfaChallengeBodySchema,
  mfaCodeRequestSchema,
  mfaVerifyRequestSchema,
  microsoftSetupRequestSchema,
  newPasswordSchema,
  oidcSessionRequestSchema,
  opaqueEnrollFinishRequestSchema,
  opaqueEnrollStartBodySchema,
  opaqueEnrollStartRequestSchema,
  opaqueLoginFinishRequestSchema,
  opaqueLoginStartBodySchema,
  opaqueLoginStartRequestSchema,
  opaquePasswordStartBodySchema,
  opaqueRecordsBodySchema,
  opaqueRegisterFinishRequestSchema,
  opaqueRegisterStartBodySchema,
  opaqueRegisterStartRequestSchema,
  opaqueRekeyFinishRequestSchema,
  opaqueRekeyStartRequestSchema,
  openVaultBodySchema,
  openVaultRequestSchema,
  passkeyBeginBodySchema,
  passkeyFinishRequestSchema,
  passkeyListBodySchema,
  passkeyRenameRequestSchema,
  passwordResetRequestSchema,
  passwordSetBodySchema,
  recoveryCodesBodySchema,
  redeemPasswordRecovery,
  restoreServerKeyRequestSchema,
  retryAfterSecs,
  rotateVaultRequestSchema,
  SIGN_IN_METHODS,
  SIGNUPS,
  sessionListBodySchema,
  setupStatusBodySchema,
  setupStatusResponseSchema,
  sharingChangedBodySchema,
  sharingChangesRequestSchema,
  sharingGroupsQuerySchema,
  sharingPageBodySchema,
  sharingPeopleRequestSchema,
  sharingPersonListBodySchema,
  signInBodySchema,
  signupDecisionBodySchema,
  signupReviewBodySchema,
  signupSubmitRequestSchema,
  signupTokenRequestSchema,
  startOverRequestSchema,
  startPasswordRecovery,
  totpConfirmRequestSchema,
  totpSetupBodySchema,
  type UserRole,
  updateUserRequestSchema,
  userBodySchema,
  userListBodySchema,
  vaultBodySchema,
  vaultOwnSlotSchema,
  vaultRetiredListBodySchema,
  vaultServerBodySchema,
  vaultSlotRequestSchema,
  vaultSlotResponseSchema,
  webauthnCreationBodySchema,
  webauthnRegisterBeginRequestSchema,
  webauthnRegisterRequestSchema,
  webauthnRequestBodySchema,
  webauthnVerifyRequestSchema,
} from "@rsauth/contracts";

const admin = {
  id: "01a21911-ec12-7385-902d-97a55e7cf894",
  username: "admin",
  displayName: "Admin",
  role: "administrator",
  disabled: false,
  pending: false,
  createdAt: "2026-11-26T18:15:34.353004Z",
  updatedAt: "2026-11-26T18:15:34.353004Z",
};

/** The first issue's message, or `undefined` when parsing succeeded. */
function issue(result: { success: boolean; error?: { issues: { message: string }[] } }) {
  return result.success ? undefined : result.error?.issues[0]?.message;
}

/** The switches every setup status carries. */
const switches = {
  emailCaptcha: true,
  administratorPasswordEnrollment: false,
  administratorMfaReset: false,
  endToEndByDefault: false,
  accessTokenChoice: false,
};

describe("responses", () => {
  test("device authorization uses OAuth fields except on the authenticated browser decision", async () => {
    const grant = deviceCodeResponseSchema.parse({
      verification_uri: "https://auth.example/app/device",
      user_code: "ABCD-EFGH-E35D",
      device_code: "client-only",
      expires_in: 300,
      interval: 5,
    });
    assert.equal(await codeForServer("https://auth.example", grant.user_code), "ABCDEFGH");
    assert.equal(await codeForServer("https://other.example", grant.user_code), null);
    const decision = { userCode: grant.user_code, approve: false };
    assert.deepEqual(deviceDecisionRequestSchema.parse(decision), decision);
    const request = { client_id: "example", device_code: grant.device_code };
    assert.equal(deviceTokenRequestSchema.safeParse(request).success, false);
    deviceTokenRequestSchema.parse({
      ...request,
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
    });
    const session = {
      access_token: "session",
      token_type: "Bearer",
      expires_in: 3600,
      expiresAt: "2026-11-26T19:15:34.353004Z",
      user: admin,
    };
    assert.deepEqual(deviceTokenResponseSchema.parse(session), session);
    assert.equal(authRoutes.deviceDecision, "/auth/device/decision");
    assert.equal(authRoutes.deviceCancel, "/auth/device/cancel");
  });

  test("setup status lists the known sign-in methods", () => {
    const data = {
      needsSetup: true,
      registration: "off",
      methods: ["microsoft", "password"],
      passwordRecovery: false,
      passwordMinLength: 15,
      ...switches,
      administratorPasswordEnrollment: true,
      administratorMfaReset: false,
      endToEndByDefault: false,
      accessTokenChoice: false,
    };
    assert.deepEqual(setupStatusBodySchema.parse({ data }).data, data);
    const unknown = { ...data, methods: ["microsoft", "saml"] };
    assert.deepEqual(setupStatusBodySchema.parse({ data: unknown }).data.methods, ["microsoft"]);
  });

  test("setup status names the OpenID Connect provider", () => {
    const body = setupStatusBodySchema.parse({
      data: {
        needsSetup: false,
        registration: "off",
        methods: ["oidc"],
        passwordRecovery: false,
        passwordMinLength: 15,
        ...switches,
        oidc: { name: "Example SSO", issuer: "https://auth.example.com", clientId: "my-app" },
      },
    });
    assert.deepEqual(body.data.methods, ["oidc"]);
    assert.equal(body.data.oidc?.clientId, "my-app");
  });

  test("setup status names the Google client", () => {
    const body = setupStatusBodySchema.parse({
      data: {
        needsSetup: false,
        registration: "off",
        methods: ["google"],
        passwordRecovery: false,
        passwordMinLength: 15,
        ...switches,
        google: {
          name: "Google",
          issuer: "https://accounts.google.com",
          clientId: "web.apps.googleusercontent.com",
        },
      },
    });
    assert.deepEqual(body.data.methods, ["google"]);
    assert.equal(body.data.google?.clientId, "web.apps.googleusercontent.com");
  });

  test("setup status must list the sign-in methods", () => {
    const status = {
      needsSetup: true,
      registration: "off",
      passwordRecovery: false,
      passwordMinLength: 15,
      ...switches,
    };
    assert.equal(setupStatusBodySchema.safeParse({ data: status }).success, false);
  });

  test("setup status names who may register, and a boolean fails", () => {
    const status = setupStatusBodySchema.parse({
      data: {
        needsSetup: false,
        registration: "pending",
        methods: [],
        passwordRecovery: true,
        passwordMinLength: 15,
        ...switches,
      },
    });
    assert.equal(status.data.registration, "pending");
    assert.equal(status.data.passwordRecovery, true);
    assert.deepEqual([...SIGNUPS], ["off", "pending", "open"]);
    const closed = { ...status.data, registrationOpen: true, registration: undefined };
    assert.equal(setupStatusBodySchema.safeParse({ data: closed }).success, false);
  });

  test("users say whether they are pending", () => {
    assert.equal(userBodySchema.parse({ data: { ...admin, pending: true } }).data.pending, true);
    assert.equal(
      userBodySchema.safeParse({ data: { ...admin, pending: undefined } }).success,
      false
    );
  });

  test("sign-in with a nanosecond expiry", () => {
    const body = signInBodySchema.parse({
      data: {
        token: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
        expiresAt: "2026-12-26T18:15:34.680729334Z",
        user: admin,
      },
    });
    assert.equal(body.data.user.role, "administrator");
    assert.equal(body.data.expiresAt, "2026-12-26T18:15:34.680729334Z");
  });

  test("sessions list", () => {
    const body = sessionListBodySchema.parse({
      items: [
        {
          id: "01a21911-ec18-76f6-861e-f709a14da803",
          current: true,
          methods: ["password"],
          assurance: "aal1",
          createdAt: "2026-11-26T18:15:34.680729Z",
          lastUsedAt: "2026-11-26T18:15:34.680729Z",
          expiresAt: "2026-12-26T18:15:34.680729Z",
          userAgent: "example/1.0",
          ip: "127.0.0.1",
        },
      ],
      total: 1,
    });
    assert.equal(body.items[0]?.current, true);
  });

  test("read credentials", () => {
    const input = { name: "MCP client", scopes: ["read"], expiresInDays: 7 };
    assert.deepEqual(createReadCredentialRequestSchema.parse(input), input);
    assert.equal(
      createReadCredentialRequestSchema.safeParse({ ...input, scopes: ["write"] }).success,
      false
    );
    const data = {
      token: "rsauth_read_example",
      accessToken: {
        id: "01a21911-ec18-76f6-861e-f709a14da804",
        name: input.name,
        scopes: input.scopes,
        createdAt: "2026-11-26T18:15:34.680729Z",
        expiresAt: "2026-12-03T18:15:34.680729Z",
      },
    };
    assert.deepEqual(createdReadCredentialBodySchema.parse({ data }).data, data);
    assert.equal(createdAccessTokenBodySchema.safeParse({ data }).success, false);
    assert.equal(
      createdReadCredentialBodySchema.safeParse({ data: { ...data, token: "rsauth_pat_example" } })
        .success,
      false
    );
    assert.equal(
      createdReadCredentialBodySchema.safeParse({
        data: { ...data, accessToken: { ...data.accessToken, scopes: ["read", "write"] } },
      }).success,
      false
    );
    assert.equal(authRoutes.readCredentials, "/auth/read-credentials");
    assert.equal(authRoutes.revokeReadCredential, "/auth/read-credentials/current");
  });

  test("personal access tokens", () => {
    const created = createdAccessTokenBodySchema.parse({
      data: {
        token: "rsauth_pat_DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
        accessToken: {
          id: "01a21911-ec18-76f6-861e-f709a14da804",
          name: "MCP client",
          scopes: ["read", "write"],
          createdAt: "2026-11-26T18:15:34.680729Z",
          expiresAt: "2026-12-26T18:15:34.680729Z",
        },
      },
    });
    assert.deepEqual(created.data.accessToken.scopes, ["read", "write"]);
    const list = accessTokenListBodySchema.parse({
      items: [{ ...created.data.accessToken, lastUsedAt: "2026-11-27T18:15:34.680729334Z" }],
      total: 1,
    });
    assert.equal(list.items[0]?.name, "MCP client");
    const later = { ...created.data.accessToken, scopes: ["read", "admin"] };
    const newer = accessTokenListBodySchema.parse({ items: [later], total: 1 });
    assert.deepEqual(newer.items[0]?.scopes, ["read"]);
    assert.equal(authRoutes.accessToken("a/b"), "/auth/tokens/a%2Fb");
    assert.equal(
      createAccessTokenRequestSchema.safeParse({ name: "x", scopes: [], expiresInDays: 30 })
        .success,
      false
    );
    assert.equal(
      createAccessTokenRequestSchema.safeParse({ name: "x", scopes: ["admin"], expiresInDays: 30 })
        .success,
      false
    );
  });

  test("users list with a locked account", () => {
    const body = userListBodySchema.parse({
      items: [
        admin,
        {
          id: "01a21911-eda7-756b-9834-1745314da6ac",
          username: "widget_maker",
          displayName: "Widget Maker",
          role: "manager",
          disabled: false,
          pending: false,
          lockedUntil: "2026-11-26T18:30:35.746530Z",
          createdAt: "2026-11-26T18:15:34.739332Z",
          updatedAt: "2026-11-26T18:15:34.739332Z",
        },
      ],
      total: 2,
    });
    assert.equal(body.items[1]?.lockedUntil, "2026-11-26T18:30:35.746530Z");
    assert.equal(body.items[0]?.lockedUntil, undefined);
  });

  test("unknown fields are dropped and unknown roles fail", () => {
    const body = userBodySchema.parse({
      data: { ...admin, avatarUrl: "https://example.com/a.png" },
    });
    assert.equal("avatarUrl" in body.data, false);
    assert.equal(userBodySchema.safeParse({ data: { ...admin, role: "auditor" } }).success, false);
  });

  test("a response with a malformed id or timestamp fails", () => {
    assert.equal(userBodySchema.safeParse({ data: { ...admin, id: "7" } }).success, false);
    assert.equal(
      userBodySchema.safeParse({ data: { ...admin, createdAt: "yesterday" } }).success,
      false
    );
  });
});

describe("errors", () => {
  test("lockout carries the wait in seconds", () => {
    const body = errorResponseSchema.parse({
      error: "Too many failed sign-in attempts. Try again in 15 minutes.",
      code: "ACCOUNT_LOCKED",
      details: { retryAfterSecs: 900 },
      requestId: "example-request-1",
    });
    assert.equal(retryAfterSecs(body), 900);
  });

  test("validation names the field", () => {
    const body = errorResponseSchema.parse({
      error: "Username must be 3 to 32 characters long.",
      code: "VALIDATION_ERROR",
      field: "username",
    });
    assert.equal(body.field, "username");
    assert.equal(retryAfterSecs(body), undefined);
  });

  test("not found names the entity", () => {
    const body = errorResponseSchema.parse({
      error: "User not found.",
      code: "ENTITY_NOT_FOUND",
      details: { entityName: "User" },
    });
    assert.equal(retryAfterSecs(body), undefined);
    assert.ok(AUTH_ERROR_CODES.some((code) => code === body.code));
  });

  test("an unknown code still parses", () => {
    const body = errorResponseSchema.parse({ error: "Later.", code: "SOMETHING_NEW" });
    assert.equal(body.code, "SOMETHING_NEW");
  });
});

describe("requests", () => {
  const start = { username: "  Alice_99 ", registrationRequest: "AQID" };
  const finish = {
    registration: "token",
    displayName: " Alice ",
    setupToken: "example-setup-token-0123456789",
    registrationRecord: "AQID",
  };

  test("registration trims like the server", () => {
    assert.equal(opaqueRegisterStartRequestSchema.parse(start).username, "Alice_99");
    assert.equal(opaqueRegisterFinishRequestSchema.parse(finish).displayName, "Alice");
  });

  test("usernames follow the server rules and messages", () => {
    const parse = (username: string) =>
      issue(opaqueRegisterStartRequestSchema.safeParse({ ...start, username }));
    assert.equal(parse("ab"), "Username must be 3 to 32 characters long.");
    assert.equal(parse("a".repeat(33)), "Username must be 3 to 32 characters long.");
    assert.equal(parse("alice-99"), "Username may contain only letters, digits, and underscores.");
    assert.equal(parse("a".repeat(32)), undefined);
  });

  test("display names count characters and refuse hidden characters", () => {
    const parse = (displayName: string) =>
      issue(opaqueRegisterFinishRequestSchema.safeParse({ ...finish, displayName }));
    assert.equal(parse("   "), "Display name is required.");
    assert.equal(parse("😀".repeat(80)), undefined);
    assert.equal(parse("😀".repeat(81)), "Display name must be at most 80 characters long.");
    for (const char of ["\u0007", "\u2028", "\u202E", "\u200B", "\u{E0041}"]) {
      assert.equal(
        parse(`Al${char}ice`),
        "Display name must not contain control or invisible characters."
      );
    }
  });

  test("display names need something to see, and take Han variation selectors", () => {
    const parse = (displayName: string) =>
      issue(opaqueRegisterFinishRequestSchema.safeParse({ ...finish, displayName }));
    assert.equal(parse("\uFE0F \uFE00"), "Display name is required.");
    assert.equal(parse("\u845B\u{E0100}\u57CE"), undefined);
    for (const name of ["A\u{E0100}", "\u845B\u{E0100}\u{E0100}"]) {
      assert.equal(parse(name), "Display name must not contain control or invisible characters.");
    }
  });

  test("passwords are measured in characters and capped in UTF-8 bytes", () => {
    const parse = (password: string, min = 15) => issue(newPasswordSchema(min).safeParse(password));
    assert.equal(parse("a".repeat(14)), "Password must be at least 15 characters long.");
    assert.equal(parse("a".repeat(15)), undefined);
    assert.equal(parse("a".repeat(19), 20), "Password must be at least 20 characters long.");
    assert.equal(parse("a".repeat(7), 1), "Password must be at least 8 characters long.");
    assert.equal(parse("😀".repeat(7), 8), "Password must be at least 8 characters long.");
    assert.equal(parse("a".repeat(256)), undefined);
    assert.equal(parse("a".repeat(257)), "Password must be at most 256 bytes long.");
  });

  test("requests accept only known roles", () => {
    const account = {
      username: "widget_maker",
      displayName: "Widget Maker",
      role: "manager",
    };
    assert.equal(inviteUserRequestSchema.safeParse(account).success, true);
    assert.equal(inviteUserRequestSchema.safeParse({ ...account, role: "auditor" }).success, false);
    assert.deepEqual(updateUserRequestSchema.parse({ disabled: true }), { disabled: true });
  });
});

test("roles are ordered from administrator down", () => {
  assert.equal(hasRole("administrator", "manager"), true);
  assert.equal(hasRole("manager", "manager"), true);
  assert.equal(hasRole("user", "manager"), false);
  assert.equal(hasRole("manager", "administrator"), false);
  assert.equal(hasRole("user", "user"), true);
});

test("unknown roles fail closed", () => {
  // A value that never went through the response schemas reads as `user`.
  const owner = "owner" as UserRole;
  const missing = undefined as unknown as UserRole;
  assert.equal(hasRole(owner, "administrator"), false);
  assert.equal(hasRole(owner, "manager"), false);
  assert.equal(hasRole(owner, "user"), true);
  assert.equal(hasRole(missing, "administrator"), false);
  // An unknown minimum is never met.
  assert.equal(hasRole("administrator", owner), false);
  assert.equal(hasRole("administrator", missing), false);
});

test("routes encode ids", () => {
  assert.equal(authRoutes.user("a/b"), "/admin/users/a%2Fb");
  assert.equal(authRoutes.unlockUser("42"), "/admin/users/42/unlock");
  assert.equal(authRoutes.approveUser("42"), "/admin/users/42/approve");
  assert.equal(authRoutes.microsoftSetup, "/auth/microsoft/setup");
  assert.equal(authRoutes.session("42"), "/auth/sessions/42");
});

test("the Microsoft setup request needs a token", () => {
  assert.equal(microsoftSetupRequestSchema.safeParse({ setupToken: "" }).success, false);
  assert.equal(microsoftSetupRequestSchema.safeParse({ setupToken: "a-token" }).success, true);
  assert.equal(forwardSetupRequestSchema.safeParse({ setupToken: "" }).success, false);
  assert.equal(forwardSetupRequestSchema.safeParse({ setupToken: "a-token" }).success, true);
});

test("the OpenID Connect session request needs a token and a nonce", () => {
  assert.equal(authRoutes.oidcSession, "/auth/oidc/session");
  assert.equal(authRoutes.oidcSetup, "/auth/oidc/setup");
  assert.equal(authRoutes.googleSession, "/auth/google/session");
  assert.equal(authRoutes.googleSetup, "/auth/google/setup");
  assert.equal(authRoutes.appleSession, "/auth/apple/session");
  assert.equal(authRoutes.appleSetup, "/auth/apple/setup");
  assert.equal(authRoutes.oktaSession, "/auth/okta/session");
  assert.equal(authRoutes.oktaSetup, "/auth/okta/setup");
  assert.equal(authRoutes.auth0Session, "/auth/auth0/session");
  assert.equal(authRoutes.auth0Setup, "/auth/auth0/setup");
  assert.equal(oidcSessionRequestSchema.safeParse({ idToken: "a.b.c", nonce: "" }).success, false);
  assert.equal(oidcSessionRequestSchema.safeParse({ idToken: "", nonce: "n" }).success, false);
  assert.equal(oidcSessionRequestSchema.safeParse({ idToken: "a.b.c", nonce: "n" }).success, true);
});

test("email sign-in takes a code with its address or the token of a link", () => {
  assert.equal(authRoutes.emailStart, "/auth/email/start");
  assert.equal(authRoutes.emailVerify, "/auth/email/verify");
  assert.ok(AUTH_ERROR_CODES.includes("INVALID_CODE"));
  assert.ok(AUTH_ERROR_CODES.includes("INVALID_CAPTCHA"));
  assert.ok(AUTH_ERROR_CODES.includes("REAUTH_REQUIRED"));
  assert.equal(emailStartRequestSchema.safeParse({ email: "not an address" }).success, false);
  assert.equal(emailStartRequestSchema.safeParse({ email: "jane@example.com" }).success, true);
  const code = { email: "jane@example.com", code: "ABCD-EFGH", request: "handle" };
  assert.equal(emailVerifyRequestSchema.safeParse(code).success, true);
  assert.equal(emailVerifyRequestSchema.safeParse({ token: "a-token" }).success, true);
  assert.equal(emailVerifyRequestSchema.safeParse({ ...code, token: "a-token" }).success, false);
  assert.equal(emailVerifyRequestSchema.safeParse({}).success, false);
  const { request: _, ...bare } = code;
  assert.equal(emailVerifyRequestSchema.safeParse(bare).success, false);
  assert.equal(passwordResetRequestSchema.safeParse(bare).success, false);
});

test("asking for a mail sends the captcha and the device token", () => {
  assert.equal(authRoutes.emailCaptcha, "/auth/email/captcha");
  assert.equal(authRoutes.emailDevice, "/auth/email/device");
  const challenge = {
    parameters: {
      algorithm: "PBKDF2/SHA-256",
      cost: 5000,
      expiresAt: 1798624619,
      keyLength: 32,
      keyPrefix: "00",
      nonce: "56e66766314a962a2edc90f0d7df9860",
      salt: "feffab6fe096dce5752d907aee94b222",
    },
    signature: "d4ba55cd",
  };
  assert.deepEqual(emailCaptchaResponseSchema.parse(challenge), challenge);
  const start = { email: "jane@example.com", captcha: "answer", device: "known" };
  assert.deepEqual(emailStartRequestSchema.parse(start), start);
  const started = { data: { expiresInSecs: 900, request: "handle" } };
  assert.deepEqual(emailStartBodySchema.parse(started), started);
  const changed = { data: { expiresInSecs: 900 } };
  assert.equal(emailStartBodySchema.safeParse(changed).success, false);
  assert.deepEqual(emailChangeBodySchema.parse(changed), changed);
  const device = { data: { device: "known", expiresAt: "2027-03-30T09:00:00Z" } };
  assert.deepEqual(emailDeviceBodySchema.parse(device), device);
});

test("password recovery takes a code with its address or the token of a link", () => {
  assert.equal(authRoutes.passwordForgot, "/auth/password/forgot");
  assert.equal(authRoutes.passwordReset, "/auth/password/reset");
  const code = { email: "jane@example.com", code: "ABCD-EFGH", request: "handle" };
  assert.equal(passwordResetRequestSchema.safeParse(code).success, true);
  assert.equal(passwordResetRequestSchema.safeParse({ token: "a-token" }).success, true);
  assert.equal(passwordResetRequestSchema.safeParse({ ...code, token: "a-token" }).success, false);
  assert.equal(passwordResetRequestSchema.safeParse({ email: "jane@example.com" }).success, false);
  const status = {
    needsSetup: false,
    registration: "off",
    methods: ["password"],
    passwordMinLength: 15,
  };
  assert.equal(setupStatusResponseSchema.safeParse(status).success, false);
  const complete = {
    ...status,
    passwordRecovery: true,
    emailCaptcha: true,
    administratorPasswordEnrollment: false,
    administratorMfaReset: true,
    endToEndByDefault: true,
    accessTokenChoice: false,
  };
  assert.deepEqual(setupStatusResponseSchema.parse(complete), complete);
  for (const field of Object.keys(complete)) {
    const partial = Object.fromEntries(Object.entries(complete).filter(([name]) => name !== field));
    assert.equal(setupStatusResponseSchema.safeParse(partial).success, false, field);
  }
});

test("vault requests refuse plaintext secrets and responses parse", () => {
  assert.equal(authRoutes.vault, "/auth/vault");
  assert.equal(authRoutes.vaultSlotUsed("a/b"), "/auth/vault/slots/a%2Fb/used");
  assert.ok(AUTH_ERROR_CODES.includes("PROOF_INVALID"));
  const slot = {
    id: "0195a2b4-7c1d-7e3f-8a9b-000000000002",
    kind: "recovery_key",
    scheme: "rsauth/v1",
    wrap: "AAAA.BBBB",
  };
  assert.equal(vaultSlotRequestSchema.safeParse(slot).success, true);
  assert.equal(vaultSlotRequestSchema.safeParse({ ...slot, recoveryKey: "x" }).success, false);
  assert.equal(vaultSlotRequestSchema.safeParse({ ...slot, kind: "prf" }).success, false);
  // Password slots carry the HKDF salt of the export key, and only they do (ADR-016).
  const password = { ...slot, kind: "password", salt: "AAAAAAAAAAAAAAAAAAAAAA" };
  assert.equal(vaultSlotRequestSchema.safeParse(password).success, true);
  const unsalted = vaultSlotRequestSchema.safeParse({ ...password, salt: undefined });
  assert.deepEqual(unsalted.error?.issues[0]?.path, ["salt"]);
  const salted = vaultSlotRequestSchema.safeParse({ ...slot, salt: "AAAA" });
  assert.deepEqual(salted.error?.issues[0]?.path, ["salt"]);
  const key = {
    ...slot,
    kind: "security_key",
    prfSalt: "AAAA",
    credentialId: "BBBB",
    rpId: "vault.example.com",
  };
  assert.equal(vaultSlotRequestSchema.safeParse(key).success, true);
  const { rpId: _, ...unbound } = key;
  const refused = vaultSlotRequestSchema.safeParse(unbound);
  assert.equal(refused.success, false, "rpId is required on security key slots");
  assert.deepEqual(refused.error?.issues[0]?.path, ["rpId"]);
  for (const rpId of ["localhost", "example.com"]) {
    assert.equal(vaultSlotRequestSchema.safeParse({ ...key, rpId }).success, true, rpId);
  }
  for (const rpId of ["intranet", "Example.com", "192.0.2.1", "https://example.com", ""]) {
    assert.equal(vaultSlotRequestSchema.safeParse({ ...key, rpId }).success, false, rpId);
  }
  // Only security key slots have one, as on the server.
  const bound = vaultSlotRequestSchema.safeParse({ ...slot, rpId: "vault.example.com" });
  assert.equal(bound.success, false);
  assert.deepEqual(bound.error?.issues[0]?.path, ["rpId"]);
  // Security key slots need one.
  const missing = vaultSlotRequestSchema.safeParse({ ...key, rpId: undefined });
  assert.equal(missing.success, false);
  assert.deepEqual(missing.error?.issues[0]?.path, ["rpId"]);
  const change = { epoch: 1, proof: "AAAA", seal: "BBBB", remove: [slot.id] };
  assert.equal(changeVaultRequestSchema.safeParse(change).success, true);
  assert.equal(changeVaultRequestSchema.safeParse({ ...change, passphrase: "x" }).success, false);
  const stamp = "2026-12-06T00:00:00Z";
  const body = {
    data: {
      scheme: "rsauth/v1",
      kid: "AAAA",
      epoch: 2,
      verifier: "BBBB",
      seal: "CCCC",
      slots: [
        { ...slot, label: "", stale: false, createdAt: stamp, updatedAt: stamp },
        { ...password, label: "", stale: true, createdAt: stamp, updatedAt: stamp },
      ],
      createdAt: stamp,
      updatedAt: stamp,
    },
  };
  assert.equal(vaultBodySchema.parse(body).data.slots[1]?.stale, true);
  // A key that ended because the person started over has no successor (ADR-029).
  const ended = { kid: "AAAA", epoch: 2, retiredAt: stamp };
  const replaced = { ...ended, nextKid: "CCCC", seal: "BBBB", wrap: "DDDD" };
  const items = [replaced, ended];
  assert.deepEqual(vaultRetiredListBodySchema.parse({ items, total: 2 }).items, items);
  const sharing = {
    revision: 0,
    proof: "AAAA",
    kid: "BBBB",
    publicKey: { scheme: "rsauth/sharing/v1", encryption: "CCCC", signing: "DDDD" },
    sealed: "EEEE",
    trust: "FFFF",
  };
  // The header names its scheme, and requests carry only the one the server accepts.
  const created = {
    scheme: "rsauth/v1",
    kid: "AAAA",
    verifier: "BBBB",
    seal: "CCCC",
    slots: [slot],
    epoch: 1,
    sharing,
  };
  assert.equal(createVaultRequestSchema.safeParse(created).success, true);
  const { epoch: _epoch, ...unnumbered } = created;
  assert.equal(createVaultRequestSchema.safeParse(unnumbered).success, false, "epoch");
  for (const scheme of ["rsauth/v2", "", undefined]) {
    assert.equal(createVaultRequestSchema.safeParse({ ...created, scheme }).success, false, scheme);
  }
  const { sharing: _sharing, ...alone } = created;
  assert.equal(createVaultRequestSchema.safeParse(alone).success, false, "sharing");
  const rotation = {
    ...created,
    epoch: 2,
    proof: "DDDD",
    retiredSeal: "EEEE",
    retiredWrap: "FFFF",
  };
  assert.equal(rotateVaultRequestSchema.safeParse(rotation).success, true);
  const own = [{ id: "0195a2b4-7c1d-7e3f-8a9b-000000000001", kid: "AAAA", sealed: "BBBB" }];
  assert.deepEqual(rotateVaultRequestSchema.parse({ ...rotation, own }).own, own);
  const nested = [{ ...own[0], parent: "0195a2b4-7c1d-7e3f-8a9b-000000000003" }];
  assert.deepEqual(rotateVaultRequestSchema.parse({ ...rotation, own: nested }).own, nested);
  assert.equal(
    rotateVaultRequestSchema.safeParse({ ...rotation, own: [{ ...own[0], parent: "extra" }] })
      .success,
    false
  );
  assert.equal(rotateVaultRequestSchema.safeParse({ ...rotation, scheme: "x" }).success, false);
});

test("a server slot comes with the server's copy and nothing else", () => {
  assert.equal(authRoutes.vaultServer, "/auth/vault/server");
  assert.equal(authRoutes.openVault, "/auth/vault/open");
  assert.equal(authRoutes.startOver, "/auth/vault/start-over");
  for (const code of ["VAULT_CLOSED", "SERVER_KEY_LOST"] as const) {
    assert.ok(AUTH_ERROR_CODES.includes(code), code);
  }
  const server = {
    id: "0195a2b4-7c1d-7e3f-8a9b-000000000005",
    kind: "server",
    scheme: "rsauth/v1",
  };
  assert.equal(vaultSlotRequestSchema.safeParse(server).success, true);
  assert.equal(vaultSlotRequestSchema.safeParse({ ...server, wrap: "" }).success, true);
  assert.equal(vaultSlotRequestSchema.safeParse({ ...server, wrap: "AAAA.BBBB" }).success, false);
  assert.equal(vaultSlotRequestSchema.safeParse({ ...server, label: "Server" }).success, false);
  const sharing = {
    revision: 0,
    proof: "AAAA",
    kid: "BBBB",
    publicKey: { scheme: "rsauth/sharing/v1", encryption: "CCCC", signing: "DDDD" },
    sealed: "EEEE",
    trust: "FFFF",
  };
  const created = {
    scheme: "rsauth/v1",
    kid: "AAAA",
    verifier: "BBBB",
    seal: "CCCC",
    slots: [server],
    epoch: 1,
    sharing,
    serverKey: "DDDD",
  };
  assert.equal(createVaultRequestSchema.safeParse(created).success, true);
  const { serverKey: _key, ...uncopied } = created;
  assert.equal(createVaultRequestSchema.safeParse(uncopied).success, false);
  const change = { epoch: 1, proof: "AAAA", seal: "BBBB", add: [server] };
  assert.equal(changeVaultRequestSchema.safeParse(change).success, false);
  assert.equal(changeVaultRequestSchema.safeParse({ ...change, serverKey: "CCCC" }).success, true);
  assert.equal(openVaultRequestSchema.safeParse({ deviceKey: "AAAA" }).success, true);
  assert.equal(startOverRequestSchema.safeParse({ kid: "AAAA" }).success, true);
  assert.equal(
    restoreServerKeyRequestSchema.safeParse({ proof: "AAAA", serverKey: "BBBB" }).success,
    true
  );
  const opened = openVaultBodySchema.parse({ data: { kid: "AAAA", sealed: "BBBB" } });
  assert.equal(opened.data.sealed, "BBBB");
  assert.equal(vaultServerBodySchema.parse({ data: { publicKey: "AAAA" } }).data.publicKey, "AAAA");
});

test("two-factor sign-in answers a challenge and skips unknown factor kinds", () => {
  assert.equal(authRoutes.mfaVerify, "/auth/mfa/verify");
  assert.equal(authRoutes.mfaStepUp, "/auth/mfa/step-up");
  assert.equal(authRoutes.totpBegin, "/auth/mfa/totp/begin");
  assert.equal(authRoutes.recoveryCodes, "/auth/mfa/recovery-codes");
  for (const code of [
    "MFA_LOCKED",
    "STEP_UP_REQUIRED",
    "LAST_FACTOR",
    "LAST_SIGN_IN",
    "ACCESS_TOKEN_CHOICE_REQUIRED",
  ] as const) {
    assert.ok(AUTH_ERROR_CODES.includes(code));
  }
  assert.deepEqual(MFA_FACTORS, ["totp", "webauthn", "recovery_code"]);
  const body = mfaChallengeBodySchema.parse({
    data: {
      status: "mfa_required",
      challenge: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
      factors: ["totp", "webauthn", "recovery_code"],
      expiresAt: "2026-12-06T18:20:34.680729334Z",
    },
  });
  assert.deepEqual(body.data.factors, ["totp", "webauthn", "recovery_code"]);
  const push = { ...body.data, factors: ["push", "totp"] };
  assert.deepEqual(mfaChallengeBodySchema.parse({ data: push }).data.factors, ["totp"]);
  const status = { ...body.data, status: "something_new" };
  assert.equal(mfaChallengeBodySchema.safeParse({ data: status }).success, false);
});

test("isMfaChallenge tells a second step from a session", () => {
  const step = mfaChallengeBodySchema.parse({
    data: {
      status: "mfa_enrollment_required",
      challenge: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
      factors: [],
      expiresAt: "2026-12-06T18:20:34.680729334Z",
    },
  }).data;
  assert.equal(isMfaChallenge(step), true);
  if (isMfaChallenge(step)) assert.equal(step.status, "mfa_enrollment_required");
  const session = signInBodySchema.parse({
    data: {
      token: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
      expiresAt: "2026-12-26T18:15:34.680729334Z",
      user: admin,
    },
  }).data;
  assert.equal(isMfaChallenge(session), false);
});

test("two-factor requests need a code, and the challenge only where the step uses it", () => {
  const verify = { challenge: "a-challenge", code: " 123456 " };
  assert.equal(mfaVerifyRequestSchema.parse(verify).code, "123456");
  assert.equal(mfaVerifyRequestSchema.safeParse({ ...verify, challenge: "" }).success, false);
  assert.equal(issue(mfaCodeRequestSchema.safeParse({ code: "  " })), "Enter a code.");
  assert.equal(mfaCodeRequestSchema.safeParse({ code: "ABCDE-FGHJK" }).success, true);
  assert.equal(totpConfirmRequestSchema.safeParse({ code: "123456" }).success, true);
  assert.equal(
    totpConfirmRequestSchema.safeParse({ code: "123456", challenge: "c".repeat(129) }).success,
    false
  );
});

test("two-factor responses parse", () => {
  const setup = totpSetupBodySchema.parse({
    data: {
      secret: "JBSWY3DPEHPK3PXP",
      uri: "otpauth://totp/Example:jane?secret=JBSWY3DPEHPK3PXP",
    },
  });
  assert.equal(setup.data.secret, "JBSWY3DPEHPK3PXP");
  const codes = recoveryCodesBodySchema.parse({ data: { codes: ["ABCDE-FGHJK"] } });
  assert.deepEqual(codes.data.codes, ["ABCDE-FGHJK"]);
  const summary = { factors: ["totp", "webauthn"], recoveryCodes: 9, required: true };
  const user = userBodySchema.parse({ data: { ...admin, mfa: summary } });
  assert.deepEqual(user.data.mfa, summary);
  assert.equal(userBodySchema.parse({ data: admin }).data.mfa, undefined);
  assert.equal(
    retryAfterSecs({ error: "Locked.", code: "MFA_LOCKED", details: { retryAfterSecs: 900 } }),
    900
  );
});

/** An assertion as Chrome's `credential.toJSON()` writes it. */
const assertion = {
  id: "q2bqIGWkWXPWwpRtt5HtGg",
  rawId: "q2bqIGWkWXPWwpRtt5HtGg",
  type: "public-key",
  authenticatorAttachment: "cross-platform",
  response: {
    clientDataJSON: "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0",
    authenticatorData: "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MBAAAABQ",
    signature: "MEUCIQDx",
    userHandle: null,
  },
  clientExtensionResults: { appid: false },
};

test("security key routes and requests follow WebAuthn Level 3 JSON", () => {
  assert.equal(authRoutes.webauthnBegin, "/auth/mfa/webauthn/begin");
  assert.equal(authRoutes.webauthnStepUpFinish, "/auth/mfa/step-up/webauthn/finish");
  assert.equal(authRoutes.webauthnRegisterBegin, "/auth/mfa/webauthn/register/begin");
  assert.equal(authRoutes.passkey("a b"), "/auth/mfa/webauthn/a%20b");
  const verify = webauthnVerifyRequestSchema.parse({
    challenge: "a-challenge",
    credential: assertion,
  });
  assert.equal(verify.credential.response.userHandle, undefined);
  assert.equal(verify.credential.authenticatorAttachment, "cross-platform");
  const unknownAttachment = webauthnVerifyRequestSchema.parse({
    challenge: "c",
    credential: { ...assertion, authenticatorAttachment: "wearable" },
  });
  assert.equal(unknownAttachment.credential.authenticatorAttachment, undefined);
  assert.deepEqual(verify.credential.clientExtensionResults, {});
  const mismatched = { ...assertion, id: "AQID" };
  assert.equal(
    webauthnVerifyRequestSchema.safeParse({ challenge: "c", credential: mismatched }).success,
    false
  );
  const padded = { ...assertion, response: { ...assertion.response, signature: "MEUCIQDx==" } };
  assert.equal(
    webauthnVerifyRequestSchema.safeParse({ challenge: "c", credential: padded }).success,
    false
  );
  assert.equal(mfaCodeRequestSchema.safeParse({ credential: assertion }).success, true);
  assert.equal(
    issue(mfaCodeRequestSchema.safeParse({ code: "123456", credential: assertion })),
    "Enter a code or use a security key."
  );
  assert.equal(issue(mfaCodeRequestSchema.safeParse({})), "Enter a code or use a security key.");
  const removal = { credential: assertion, accessTokens: "keep" };
  assert.equal(factorRemovalRequestSchema.parse(removal).accessTokens, "keep");
  assert.equal(
    issue(factorRemovalRequestSchema.safeParse({ accessTokens: "end" })),
    "Enter a code or use a security key."
  );
  assert.equal(
    factorRemovalRequestSchema.safeParse({ ...removal, accessTokens: "all" }).success,
    false
  );
  const registration = webauthnRegisterRequestSchema.parse({
    label: "  Desk key ",
    credential: {
      id: "AQID",
      rawId: "AQID",
      type: "public-key",
      authenticatorAttachment: null,
      response: {
        clientDataJSON: "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0",
        attestationObject: "o2NmbXRkbm9uZQ",
        transports: ["usb"],
        publicKeyAlgorithm: -7,
      },
      clientExtensionResults: { credProps: { rk: true } },
    },
  });
  assert.equal(registration.label, "Desk key");
  assert.equal(registration.credential.clientExtensionResults?.credProps?.rk, true);
  // PRF results are a vault secret and fail, as on the server; `prf.enabled` alone is fine.
  const enabled = webauthnRegisterRequestSchema.parse({
    credential: {
      ...registration.credential,
      clientExtensionResults: { credProps: { rk: true }, prf: { enabled: true } },
    },
  });
  assert.equal(enabled.credential.clientExtensionResults?.prf?.enabled, true);
  const leak = { prf: { results: { first: "c2VjcmV0" } } };
  assert.equal(
    webauthnRegisterRequestSchema.safeParse({
      credential: { ...registration.credential, clientExtensionResults: leak },
    }).success,
    false
  );
  assert.equal(
    webauthnVerifyRequestSchema.safeParse({
      challenge: "c",
      credential: { ...assertion, clientExtensionResults: leak },
    }).success,
    false
  );
  assert.equal(
    mfaCodeRequestSchema.safeParse({ credential: { ...assertion, clientExtensionResults: leak } })
      .success,
    false
  );
  assert.equal(issue(passkeyRenameRequestSchema.safeParse({ label: " " })), "Enter a name.");
});

test("security key responses parse", () => {
  const creation = webauthnCreationBodySchema.parse({
    data: {
      rp: { id: "example.com", name: "Example" },
      user: { id: "AZLnNf7Bc4WQLZelXn_4lA", name: "admin", displayName: "Admin" },
      challenge: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -8 },
        { type: "public-key", alg: -257 },
      ],
      timeout: 300000,
      excludeCredentials: [{ type: "public-key", id: "AQID", transports: ["usb"] }],
      authenticatorSelection: {
        residentKey: "preferred",
        requireResidentKey: false,
        userVerification: "preferred",
      },
      attestation: "none",
      extensions: { credProps: true },
      hints: ["security-key"],
    },
  });
  assert.equal(creation.data.rp.id, "example.com");
  assert.equal(creation.data.excludeCredentials.length, 1);
  // What `PublicKeyCredential.parseCreationOptionsFromJSON` takes, checked by `tsc`.
  const creationJson: PublicKeyCredentialCreationOptionsJSON = creation.data;
  assert.equal(creationJson.attestation, "none");
  const unknownLevel = {
    ...creation.data,
    authenticatorSelection: { ...creation.data.authenticatorSelection, userVerification: "always" },
  };
  assert.equal(webauthnCreationBodySchema.safeParse({ data: unknownLevel }).success, false);
  const request = webauthnRequestBodySchema.parse({
    data: {
      challenge: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
      timeout: 300000,
      rpId: "example.com",
      allowCredentials: [{ type: "public-key", id: "AQID" }],
      userVerification: "preferred",
    },
  });
  assert.equal(request.data.allowCredentials[0]?.id, "AQID");
  const requestJson: PublicKeyCredentialRequestOptionsJSON = request.data;
  assert.equal(requestJson.userVerification, "preferred");
  const keys = passkeyListBodySchema.parse({
    items: [
      {
        id: "01a21911-ec12-7385-902d-97a55e7cf894",
        credentialId: "AQID",
        label: "Desk key",
        transports: ["usb", "nfc"],
        backupEligible: false,
        backupState: false,
        discoverable: true,
        signIn: false,
        createdAt: "2026-12-06T18:15:34.353004Z",
      },
    ],
    total: 1,
  });
  assert.equal(keys.items[0]?.lastUsedAt, undefined);
});

test("passkey sign-in parses its ceremony and refuses an empty token", () => {
  assert.equal(authRoutes.passkeyBegin, "/auth/passkey/begin");
  assert.equal(authRoutes.resetUserMfa("a b"), "/admin/users/a%20b/mfa");
  assert.ok(SIGN_IN_METHODS.includes("passkey"));
  assert.ok(SIGN_IN_METHODS.includes("forward"));
  assert.equal(authRoutes.forwardSession, "/auth/forward/session");
  const begin = passkeyBeginBodySchema.parse({
    data: {
      token: "c2VjcmV0LXRva2Vu",
      options: {
        challenge: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
        timeout: 300000,
        rpId: "example.com",
        allowCredentials: [],
        userVerification: "required",
      },
      expiresAt: "2026-12-06T18:20:34.353004Z",
    },
  });
  const requestJson: PublicKeyCredentialRequestOptionsJSON = begin.data.options;
  assert.equal(requestJson.userVerification, "required");
  const credential = {
    id: "AQID",
    rawId: "AQID",
    type: "public-key",
    response: {
      clientDataJSON: "e30",
      authenticatorData: "AAAA",
      signature: "MEUC",
      userHandle: "AQ",
    },
    clientExtensionResults: {},
  };
  assert.equal(passkeyFinishRequestSchema.safeParse({ token: "t", credential }).success, true);
  assert.equal(passkeyFinishRequestSchema.safeParse({ token: "", credential }).success, false);
  assert.equal(webauthnRegisterBeginRequestSchema.parse({ passkey: true }).passkey, true);
});

test("OPAQUE routes and requests carry base64url messages", () => {
  assert.equal(authRoutes.opaqueLoginStart, "/auth/opaque/login/start");
  assert.equal("login" in authRoutes, false, "no route takes the password itself");
  const start = opaqueLoginStartRequestSchema.safeParse({
    username: "alice",
    credentialRequest: "AQID",
  });
  assert.equal(start.success, true);
  const padded = opaqueLoginStartRequestSchema.safeParse({
    username: "alice",
    credentialRequest: "AQID==",
  });
  assert.equal(issue(padded), "Must be base64url without padding.");
  assert.equal(
    opaqueLoginFinishRequestSchema.safeParse({ login: "token", credentialFinalization: "" })
      .success,
    false
  );
  const finish = opaqueRegisterFinishRequestSchema.parse({
    registration: "token",
    displayName: "  Alice  ",
    registrationRecord: "AQID",
  });
  assert.equal(finish.setupToken, undefined);
});

test("OPAQUE responses parse", () => {
  const login = opaqueLoginStartBodySchema.parse({
    data: {
      login: "Fv7pD5sYxL3qN8rT2wK6mH0cJ9bA4eG1uZ5yX7vQ3iO",
      credentialResponse: "AQID",
      expiresAt: "2026-12-12T18:16:34.353004Z",
    },
  });
  assert.equal(login.data.credentialResponse, "AQID");
  const registration = opaqueRegisterStartBodySchema.parse({
    data: {
      registration: "token",
      registrationResponse: "AQID",
      expiresAt: "2026-12-12T18:16:34.353004123Z",
      extra: true,
    },
  });
  assert.equal(registration.data.registrationResponse, "AQID");
  const change = opaquePasswordStartBodySchema.parse({
    data: {
      change: "token",
      credentialResponse: "AQID",
      registrationResponse: "BAUG",
      expiresAt: "2026-12-12T18:16:34Z",
    },
  });
  assert.equal(change.data.registrationResponse, "BAUG");
});

test("enrollments carry no password and parse", () => {
  assert.equal(authRoutes.inviteUser, "/admin/users/invite");
  assert.equal(authRoutes.enrollUser("a/b"), "/admin/users/a%2Fb/enroll");
  assert.equal(authRoutes.opaqueEnrollStart, "/auth/opaque/enroll/start");
  assert.equal(authRoutes.opaqueEnrollFinish, "/auth/opaque/enroll/finish");
  const invite = inviteUserRequestSchema.parse({
    username: "bob",
    displayName: " Bob ",
    role: "user",
    temporaryPassword: "dropped, never sent",
  });
  assert.equal("temporaryPassword" in invite, false);
  const enrollment = enrollmentBodySchema.parse({
    data: {
      user: {
        id: "0193a8a4-6f1e-7b7a-9c55-2d1f4e6b8a90",
        username: "bob",
        displayName: "Bob",
        role: "user",
        disabled: false,
        pending: false,
        createdAt: "2026-12-06T18:15:34Z",
        updatedAt: "2026-12-06T18:15:34Z",
      },
      enrollment: "Fv7pD5sYxL3qN8rT2wK6mH0cJ9bA4eG1uZ5yX7vQ3iO",
      expiresAt: "2026-12-09T18:15:34Z",
      passkeysEnded: 1,
      contentNeedsKey: false,
    },
  });
  assert.equal(enrollment.data.user.pending, false);
  const set = passwordSetBodySchema.parse({ data: { passkeysEnded: 0, contentNeedsKey: true } });
  assert.equal(set.data.contentNeedsKey, true);
  assert.equal(authRoutes.opaqueConfirm, "/auth/opaque/confirm");
  assert.equal(
    opaqueEnrollStartRequestSchema.safeParse({ enrollment: "", registrationRequest: "AQID" })
      .success,
    false
  );
  const start = opaqueEnrollStartBodySchema.parse({
    data: {
      registration: "token",
      registrationResponse: "AQID",
      username: "bob",
      expiresAt: "2026-12-12T18:16:34Z",
    },
  });
  assert.equal(start.data.username, "bob");
  assert.equal(
    opaqueEnrollFinishRequestSchema.safeParse({ registration: "token", registrationRecord: "" })
      .success,
    false
  );
});

test("self-signup requests and answers parse", () => {
  assert.equal(authRoutes.signup, "/auth/signup");
  assert.equal(authRoutes.rejectUser("a b"), "/admin/users/a%20b/reject");
  const body = signupSubmitRequestSchema.parse({ note: "  From accounting  " });
  assert.equal(body.note, "From accounting");
  assert.equal(signupSubmitRequestSchema.safeParse({ note: "x".repeat(1001) }).success, false);
  assert.equal(signupSubmitRequestSchema.safeParse({ email: "nope" }).success, false);
  assert.equal(signupTokenRequestSchema.safeParse({ token: "" }).success, false);
  const user = {
    id: "0193a8a4-6f1e-7b7a-9c55-2d1f4e6b8a90",
    username: "jane",
    displayName: "Jane",
    role: "user",
    disabled: false,
    pending: true,
    createdAt: "2026-12-06T18:15:34Z",
    updatedAt: "2026-12-06T18:15:34Z",
  };
  const review = signupReviewBodySchema.parse({
    data: {
      user,
      verdict: "approve",
      method: "password",
      email: "jane@example.com",
      emailVerified: false,
      requestedAt: "2026-12-06T18:15:34Z",
      expiresAt: "2026-12-13T18:15:34Z",
    },
  });
  assert.equal(review.data.verdict, "approve");
  const decided = signupDecisionBodySchema.parse({ data: { user, verdict: "reject" } });
  assert.equal(decided.data.verdict, "reject");
});

test("a sign-in under the previous OPAQUE setup carries a rekey token", () => {
  assert.equal(authRoutes.opaqueRekeyStart, "/auth/opaque/rekey/start");
  assert.equal(authRoutes.opaqueRekeyFinish, "/auth/opaque/rekey/finish");
  assert.equal(authRoutes.opaqueRecords, "/admin/opaque/records");
  const session = signInBodySchema.parse({
    data: {
      token: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
      expiresAt: "2026-12-26T18:15:34.680729334Z",
      user: admin,
      rekey: "Fv7pD5sYxL3qN8rT2wK6mH0cJ9bA4eG1uZ5yX7vQ3iO",
    },
  });
  assert.equal(session.data.rekey, "Fv7pD5sYxL3qN8rT2wK6mH0cJ9bA4eG1uZ5yX7vQ3iO");
  const step = mfaChallengeBodySchema.parse({
    data: {
      status: "mfa_required",
      challenge: "DJfZzvbsFkdvtMYcOqM0Kf7g5wZ_Reu6TLwhsF8RKDY",
      factors: ["totp"],
      expiresAt: "2026-12-06T18:20:34.680729334Z",
      rekey: "Fv7pD5sYxL3qN8rT2wK6mH0cJ9bA4eG1uZ5yX7vQ3iO",
    },
  });
  assert.equal(isMfaChallenge(step.data), true);
  assert.equal(step.data.rekey, "Fv7pD5sYxL3qN8rT2wK6mH0cJ9bA4eG1uZ5yX7vQ3iO");
  assert.equal(
    opaqueRekeyStartRequestSchema.safeParse({ rekey: "", registrationRequest: "AQID" }).success,
    false
  );
  assert.equal(
    opaqueRekeyStartRequestSchema.safeParse({ rekey: "token", registrationRequest: "AQID" })
      .success,
    true
  );
  assert.equal(
    opaqueRekeyFinishRequestSchema.safeParse({ registration: "token", registrationRecord: "" })
      .success,
    false
  );
  const during = opaqueRecordsBodySchema.parse({ data: { current: 12, previous: 3 } });
  assert.equal(during.data.previous, 3);
  const after = opaqueRecordsBodySchema.parse({ data: { current: 15 } });
  assert.equal(after.data.previous, undefined);
});

test("binds a value to one server, as `rsauth::bind_to_server` does", async () => {
  assert.equal(
    await bindToServer("https://AUTH.example:443/api", "value"),
    "aAgbm3Ppo5hHcjKB8ZG6kNKYpT9CVV5mk7FFTbzqa80"
  );
  assert.notEqual(
    await bindToServer("https://other.example", "value"),
    "aAgbm3Ppo5hHcjKB8ZG6kNKYpT9CVV5mk7FFTbzqa80"
  );
});

test("reads an address as `rsauth::bind_to_server` does", async () => {
  const list = new URL("./server-addresses.json", import.meta.url);
  const addresses: [string, string | null][] = JSON.parse(readFileSync(list, "utf8"));
  for (const [address, origin] of addresses) {
    if (origin === null) {
      await assert.rejects(bindToServer(address, "value"), TypeError, address);
      await assert.rejects(codeForServer(address, "ABCD-EFGH-E35D"), TypeError, address);
    } else {
      const expected = createHash("sha256").update(`${origin}\nvalue`).digest("base64url");
      assert.equal(await bindToServer(address, "value"), expected, address);
    }
  }
});

test("sends a mailed code only to its server, as `rsauth::code_for_server` does", async () => {
  const server = "https://auth.example";
  assert.equal(await codeForServer(server, "abcd-efgh-e35d"), "ABCDEFGH");
  assert.equal(await codeForServer(`${server}:443/api`, "ABCD EFGH E35D"), "ABCDEFGH");
  assert.equal(await codeForServer("https://other.example", "ABCD-EFGH-E35D"), null);
  assert.equal(await codeForServer(server, "ABCD-EFGH"), null);
  assert.equal(await codeForServer(server, "ABCD-EFGJ-E35D"), null);
});

test("recovery client completes the typed OPAQUE enrollment without sending the password", async () => {
  const expiry = "2026-12-09T18:15:34Z";
  const responses = [
    { data: { expiresInSecs: 900, request: "handle" } },
    {
      data: {
        user: admin,
        enrollment: "one-use",
        expiresAt: expiry,
        passkeysEnded: 1,
        contentNeedsKey: true,
      },
    },
    {
      data: {
        username: "admin",
        registration: "state",
        registrationResponse: "AQID",
        expiresAt: expiry,
      },
    },
    { data: { passkeysEnded: 0, contentNeedsKey: true } },
  ];
  const calls: unknown[] = [];
  const post = async (route: string, body: unknown) => {
    calls.push({ route, body });
    return responses.shift();
  };
  const mail = await startPasswordRecovery(post, {
    email: "jane@example.com",
    captcha: "answer",
  });
  assert.equal(mail.expiresInSecs, 900);
  assert.equal(mail.request, "handle");
  await assert.rejects(
    redeemPasswordRecovery(post, {
      email: "jane@example.com",
      token: "both",
      code: "ABCD-EFGH",
      request: "handle",
    })
  );
  const proof = await redeemPasswordRecovery(post, { token: "mail" });
  assert.equal(proof.passkeysEnded, 1);
  const password = "the new password";
  const result = await enrollPassword(
    post,
    {
      startRegistration(input) {
        assert.equal(input.password, password);
        return { clientRegistrationState: "local", registrationRequest: "AQID" };
      },
      finishRegistration(input) {
        assert.equal(input.password, password);
        assert.equal(input.clientRegistrationState, "local");
        return { registrationRecord: "AwIB" };
      },
    },
    proof.enrollment,
    password,
    15
  );
  assert.equal(result.contentNeedsKey, true);
  assert.deepEqual(calls, [
    { route: authRoutes.passwordForgot, body: { email: "jane@example.com", captcha: "answer" } },
    { route: authRoutes.passwordReset, body: { token: "mail" } },
    {
      route: authRoutes.opaqueEnrollStart,
      body: { enrollment: "one-use", registrationRequest: "AQID" },
    },
    {
      route: authRoutes.opaqueEnrollFinish,
      body: { registration: "state", registrationRecord: "AwIB" },
    },
  ]);
});

test("batch sharing lookup parses strict requests and public key lists", () => {
  const account = "0195a2b4-7c1d-7e3f-8a9b-000000000001";
  const request = { accounts: [account, account] };
  assert.equal(authRoutes.sharingPeople, "/auth/sharing/people");
  assert.deepEqual(sharingPeopleRequestSchema.parse(request), request);
  assert.equal(sharingPeopleRequestSchema.safeParse({ accounts: [] }).success, false);
  assert.equal(sharingPeopleRequestSchema.safeParse({ accounts: ["invalid"] }).success, false);
  assert.equal(
    sharingPeopleRequestSchema.safeParse({ accounts: Array(101).fill(account) }).success,
    false
  );
  assert.equal(sharingPeopleRequestSchema.safeParse({ ...request, proof: "extra" }).success, false);
  const answer = {
    items: [
      {
        account,
        publicKey: {
          scheme: "rsauth/sharing/v1",
          encryption: Buffer.alloc(1216).toString("base64url"),
          signing: Buffer.alloc(32).toString("base64url"),
        },
      },
    ],
    total: 1,
  };
  assert.deepEqual(sharingPersonListBodySchema.parse(answer), answer);
});

test("a sharing page parses shared and private groups and rejects unknown own-slot fields", () => {
  const parent = "0195a2b4-7c1d-7e3f-8a9b-000000000221";
  const account = "0195a2b4-7c1d-7e3f-8a9b-000000000222";
  const shared = {
    id: parent,
    headers: [{ header: "{}", signature: "c2ln" }],
    grant: "Z3JhbnQ",
    past: [],
    accepted: true,
    members: [{ account, open: false, accepted: true, fingerprint: "aGFzaA", signing: "a2V5" }],
  };
  const privateGroup = {
    id: "0195a2b4-7c1d-7e3f-8a9b-000000000223",
    own: { kid: "a2lk", sealed: "c2VhbGVk", parent },
    headers: [],
    past: [],
    accepted: true,
    members: [],
  };
  const data = {
    history: "0195a2b4-7c1d-7e3f-8a9b-000000000224",
    kid: "a2lk",
    position: 11,
    revision: 1,
    more: false,
    gone: [],
  };
  const page = { data: { ...data, groups: [shared, privateGroup] } };
  assert.deepEqual(sharingPageBodySchema.parse(page), page);
  const unknown = { ...privateGroup, own: { ...privateGroup.own, secret: "unexpected" } };
  assert.equal(
    sharingPageBodySchema.safeParse({ data: { ...data, groups: [unknown] } }).success,
    false
  );
});

test("a sharing batch parses private and shared changes and its receipt", () => {
  const parent = "0195a2b4-7c1d-7e3f-8a9b-000000000221";
  const child = "0195a2b4-7c1d-7e3f-8a9b-000000000222";
  const removed = "0195a2b4-7c1d-7e3f-8a9b-000000000223";
  const shared = {
    id: parent,
    new: false,
    headers: [{ header: "{}", signature: "c2ln" }],
    grants: [{ account: child, sealed: "Z3JhbnQ" }],
    past: { kid: "a2lk", wrap: "d3JhcA" },
  };
  const request = {
    proof: "cHJvb2Y",
    groups: [{ id: child, new: true, own: { kid: "a2lk", sealed: "c2VhbGVk", parent } }, shared],
    delete: [removed],
    trust: { revision: 1, sealed: "c2VhbGVk" },
  };
  assert.equal(authRoutes.sharingChanges, "/auth/sharing/changes");
  assert.deepEqual(sharingChangesRequestSchema.parse(request), request);
  assert.equal(sharingChangesRequestSchema.safeParse({ proof: request.proof }).success, false);
  assert.equal(
    sharingChangesRequestSchema.safeParse({ ...request, delete: Array(1999).fill(removed) })
      .success,
    false
  );
  for (const invalid of [
    { ...request, extra: true },
    { ...request, trust: { ...request.trust, extra: true } },
    {
      ...request,
      groups: [{ ...shared, past: { ...shared.past, extra: true } }],
    },
  ]) {
    assert.equal(sharingChangesRequestSchema.safeParse(invalid).success, false);
  }
  for (const revision of [{ revision: 2 }, {}]) {
    const answer = { data: { history: parent, position: 11, ...revision } };
    assert.deepEqual(sharingChangedBodySchema.parse(answer), answer);
  }
});

test("the id of a slot or a group is any UUID that the server accepts", () => {
  const account = "0198c3d2-7890-4000-8000-000000000001";
  const slot = (id: string) => ({
    id,
    kind: "recovery_key",
    scheme: "rsauth/v1",
    label: "Paper",
    wrap: "AAAA.BBBB",
  });
  const own = (parent: string) => ({ kid: "AAAA", sealed: "AAAA", parent });
  const group = (id: string, parent: string) => ({
    id,
    own: own(parent),
    headers: [],
    past: [],
    members: [{ account, accepted: true, open: false, fingerprint: "BBBB", signing: "AAAA" }],
    accepted: true,
  });
  const page = (ids: { group?: string; parent?: string; gone?: string; after?: string }) => ({
    data: {
      history: account,
      kid: "AAAA",
      position: 1,
      revision: 1,
      more: false,
      groups: [group(ids.group ?? account, ids.parent ?? account)],
      gone: [ids.gone ?? account],
      afterGroup: ids.after ?? account,
    },
  });
  const change = (id: string, parent: string) => ({
    proof: "AAAA",
    groups: [{ id, new: true, own: own(parent) }],
  });
  const vault = (remove: string) => ({ epoch: 1, proof: "AAAA", seal: "AAAA", remove: [remove] });
  const stored = (id: string) => ({
    ...slot(id),
    stale: false,
    createdAt: "2026-01-01T00:00:00Z",
    updatedAt: "2026-01-01T00:00:00Z",
  });
  type Schema = {
    safeParse(value: unknown): { success: boolean; error?: { message: string } | undefined };
  };
  const places: [string, Schema, (id: string) => unknown][] = [
    ["a group on a page", sharingPageBodySchema, (id) => page({ group: id })],
    ["its parent", sharingPageBodySchema, (id) => page({ parent: id })],
    ["a lost group", sharingPageBodySchema, (id) => page({ gone: id })],
    ["where the next page starts", sharingPageBodySchema, (id) => page({ after: id })],
    ["the query for it", sharingGroupsQuerySchema, (id) => ({ afterGroup: id })],
    ["a changed group", sharingChangesRequestSchema, (id) => change(id, account)],
    ["its new parent", sharingChangesRequestSchema, (id) => change(account, id)],
    ["a deleted group", sharingChangesRequestSchema, (id) => ({ proof: "AAAA", delete: [id] })],
    ["a private slot", vaultOwnSlotSchema, (id) => ({ id, kid: "AAAA", sealed: "AAAA" })],
    ["its parent", vaultOwnSlotSchema, (id) => ({ id: account, ...own(id) })],
    ["a new vault slot", vaultSlotRequestSchema, slot],
    ["a stored vault slot", vaultSlotResponseSchema, stored],
    ["a removed vault slot", changeVaultRequestSchema, vault],
  ];
  const ids = [
    "00000000-0000-0000-0000-000000000001",
    "0198c3d2-7890-f000-0000-000000000001",
    "ffffffff-ffff-ffff-ffff-fffffffffffe",
  ];
  for (const [place, schema, body] of places) {
    for (const id of ids) {
      const parsed = schema.safeParse(body(id));
      assert.equal(parsed.success, true, `${place}: ${parsed.error?.message}`);
    }
    assert.equal(schema.safeParse(body("not-an-id")).success, false, place);
  }
});
