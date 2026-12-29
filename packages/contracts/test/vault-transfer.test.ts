import assert from "node:assert/strict";
import { test } from "node:test";
import {
  approveVaultTransferRequestSchema,
  authRoutes,
  vaultTransferBodySchema,
  vaultTransferOfferBodySchema,
  vaultTransferOfferSchema,
  vaultTransferRequestSchema,
} from "@rsauth/contracts";

test("the vault relay carries public offers and nullable sealed replies", () => {
  const requestId = "b2bdefbc-de76-4f37-ad25-aa8ddbb20ec3";
  const offer = {
    requestId,
    recipientPublic: { scheme: "rsauth/sharing/v1", encryption: "AAAA", signing: "BBBB" },
    account: "b0b3e4eb-b94d-4c36-ab06-9784ea9bfef7",
    origin: "https://example.com",
    kid: "AAAA",
    epoch: 7,
    expiresAt: 1798536000,
  };

  assert.equal(authRoutes.vaultTransfer, "/auth/vault/transfer");
  assert.equal(authRoutes.vaultTransferOffer, "/auth/vault/transfer/offer");
  assert.equal(authRoutes.approveVaultTransfer, "/auth/vault/transfer/approve");
  assert.equal(authRoutes.collectVaultTransfer, "/auth/vault/transfer/collect");
  assert.deepEqual(vaultTransferOfferSchema.parse(offer), offer);
  assert.deepEqual(vaultTransferOfferBodySchema.parse({ data: offer }), { data: offer });
  assert.equal(vaultTransferOfferSchema.safeParse({ ...offer, secret: "qr" }).success, false);
  assert.equal(
    vaultTransferRequestSchema.safeParse({ requestId: requestId.toUpperCase() }).success,
    false
  );
  assert.deepEqual(vaultTransferBodySchema.parse({ data: { sealed: null } }), {
    data: { sealed: null },
  });
  assert.equal(vaultTransferBodySchema.safeParse({ data: {} }).success, false);
  assert.equal(
    approveVaultTransferRequestSchema.safeParse({
      requestId,
      proof: "AAAA",
      sealed: "A".repeat(1644),
    }).success,
    true
  );
});
